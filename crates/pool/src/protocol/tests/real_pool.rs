use super::super::{SYSTEM_DATASET, ScopedObjects};
use crate::Pool;
use contracts::{
    ObjectService,
    puts::{PutPreparation, VerifiedBufferedPut},
};
use model::*;
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct CountingForwarder {
    inner: Arc<dyn ObjectService>,
    prepare_calls: AtomicUsize,
    put_object_calls: AtomicUsize,
    put_bytes_calls: AtomicUsize,
    put_buffered_calls: AtomicUsize,
}

impl CountingForwarder {
    fn new(inner: Arc<dyn ObjectService>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            prepare_calls: AtomicUsize::new(0),
            put_object_calls: AtomicUsize::new(0),
            put_bytes_calls: AtomicUsize::new(0),
            put_buffered_calls: AtomicUsize::new(0),
        })
    }
}

impl ObjectService for CountingForwarder {
    contracts::delegate_object_service!(self => self.inner;
        head_object,
        get_range,
        delete_object,
        list_objects,
        rename_object,
    );

    fn prepare_put(
        self: Arc<Self>,
        d: DatasetId,
        k: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        Arc::clone(&self.inner).prepare_put(d, k, bytes)
    }

    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        input: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.put_object_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_object(d, k, input, c, m)
    }

    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        input: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.put_bytes_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_object_bytes(d, k, input, c, m)
    }

    fn put_verified_buffered(
        &self,
        d: DatasetId,
        k: &str,
        input: VerifiedBufferedPut,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        self.put_buffered_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_verified_buffered(d, k, input, c, m)
    }
}

#[test]
fn scoped_real_pool_buffered_put_takes_native_path_and_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scoped-native.img");
    let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());

    let forwarder = CountingForwarder::new(pool.offline_user_objects());
    let scoped_user: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::tenant(forwarder.clone(), "tenant-a").unwrap());
    let dataset = DatasetId(2);
    let max_len = contracts::MAX_BUFFERED_PUT_BYTES;

    assert!(
        Arc::clone(&scoped_user)
            .prepare_put(dataset, "empty.bin", 0)
            .unwrap()
            .is_none()
    );
    assert!(
        Arc::clone(&scoped_user)
            .prepare_put(dataset, "over.bin", max_len + 1)
            .unwrap()
            .is_none()
    );
    let Some(PutPreparation::Buffered(plan)) = Arc::clone(&scoped_user)
        .prepare_put(dataset, "native-64k.bin", max_len)
        .unwrap()
    else {
        panic!("expected native buffered preparation at MAX_BUFFERED_PUT_BYTES");
    };
    assert!(plan.matches(dataset, "native-64k.bin", max_len));

    let mut payload = vec![0u8; max_len];
    blake3::Hasher::new()
        .update(b"scoped-native-64k-payload")
        .finalize_xof()
        .fill(&mut payload);

    let published = plan
        .publish(payload.clone(), ObjectCondition::Missing, b"native-meta")
        .unwrap();
    assert_eq!(
        (published.dataset_id, published.key.as_str(), published.size),
        (dataset, "native-64k.bin", max_len as u64)
    );
    assert_eq!(forwarder.prepare_calls.load(Ordering::SeqCst), 3);
    // Publication stays with the pool publisher bound at preparation, never re-entering the
    // intermediate service's own buffered publisher.
    assert_eq!(forwarder.put_buffered_calls.load(Ordering::SeqCst), 0);
    assert_eq!(forwarder.put_bytes_calls.load(Ordering::SeqCst), 0);
    assert_eq!(forwarder.put_object_calls.load(Ordering::SeqCst), 0);

    let before = store.generation().unwrap();
    let Some(PutPreparation::Buffered(conflict_plan)) = Arc::clone(&scoped_user)
        .prepare_put(dataset, "native-64k.bin", max_len)
        .unwrap()
    else {
        panic!("expected native buffered preparation for conflict check");
    };
    assert!(matches!(
        conflict_plan.publish(payload.clone(), ObjectCondition::Missing, b"native-meta"),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.generation().unwrap(), before);

    let small_bytes = b"scoped-bytes-body";
    let by_bytes = scoped_user
        .put_object_bytes(
            dataset,
            "bytes.bin",
            small_bytes,
            ObjectCondition::Missing,
            b"bytes-meta",
        )
        .unwrap();
    assert_eq!(by_bytes.key, "bytes.bin");
    assert_eq!(forwarder.put_bytes_calls.load(Ordering::SeqCst), 1);
    assert_eq!(forwarder.put_object_calls.load(Ordering::SeqCst), 0);

    let system = pool.protocol_objects("proto-a").unwrap();
    let Some(PutPreparation::Buffered(sys_plan)) = Arc::clone(&system)
        .prepare_put(SYSTEM_DATASET, "ledger.bin", 128)
        .unwrap()
    else {
        panic!("expected native buffered preparation on protocol_objects");
    };
    assert!(sys_plan.matches(SYSTEM_DATASET, "ledger.bin", 128));
    let sys_payload = vec![0x5Au8; 128];
    let sys_obj = sys_plan
        .publish(sys_payload.clone(), ObjectCondition::Missing, b"sys")
        .unwrap();
    assert_eq!(sys_obj.key, "ledger.bin");

    let tenant_proto = pool.tenant_protocol_objects("tenant-a").unwrap();
    let Some(PutPreparation::Buffered(tp_plan)) = Arc::clone(&tenant_proto)
        .prepare_put(dataset, "tenant-proto.bin", 64)
        .unwrap()
    else {
        panic!("expected native buffered preparation on tenant_protocol_objects");
    };
    assert!(tp_plan.matches(dataset, "tenant-proto.bin", 64));
    let tp_payload = vec![0xA5u8; 64];
    let tp_obj = tp_plan
        .publish(tp_payload.clone(), ObjectCondition::Missing, b"tp")
        .unwrap();
    assert_eq!(tp_obj.key, "tenant-proto.bin");

    drop((scoped_user, forwarder, system, tenant_proto, store, pool));

    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let reopened_user: Arc<dyn ObjectService> =
        Arc::new(ScopedObjects::tenant(reopened.offline_user_objects(), "tenant-a").unwrap());
    let reopened_system = reopened.protocol_objects("proto-a").unwrap();
    let reopened_tenant_proto = reopened.tenant_protocol_objects("tenant-a").unwrap();

    for (service, expected, expected_bytes) in [
        (&reopened_user, &published, payload.as_slice()),
        (&reopened_user, &by_bytes, small_bytes.as_slice()),
        (&reopened_system, &sys_obj, sys_payload.as_slice()),
        (&reopened_tenant_proto, &tp_obj, tp_payload.as_slice()),
    ] {
        let head = service
            .head_object(expected.dataset_id, &expected.key)
            .unwrap();
        assert_eq!(head.version, expected.version);
        assert_eq!(head.application_metadata, expected.application_metadata);
        let mut out = Vec::new();
        service.get_range(&head, 0, head.size, &mut out).unwrap();
        assert_eq!(out, expected_bytes);
    }
}
