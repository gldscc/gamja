use super::super::{SYSTEM_DATASET, ScopedObjects};
use crate::Pool;
use contracts::{
    ObjectCloning, ObjectService,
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
    compose_calls: AtomicUsize,
    composed_key_ptr: AtomicUsize,
}

impl CountingForwarder {
    fn new(inner: Arc<dyn ObjectService>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            prepare_calls: AtomicUsize::new(0),
            put_object_calls: AtomicUsize::new(0),
            put_bytes_calls: AtomicUsize::new(0),
            put_buffered_calls: AtomicUsize::new(0),
            compose_calls: AtomicUsize::new(0),
            composed_key_ptr: AtomicUsize::new(0),
        })
    }
}

impl ObjectService for CountingForwarder {
    contracts::delegate_object_service!(self => self.inner;
        cloning_as_self,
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
    ) -> Result<model::PutOutcome> {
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
    ) -> Result<model::PutOutcome> {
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
    ) -> Result<model::PutOutcome> {
        self.put_buffered_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.put_verified_buffered(d, k, input, c, m)
    }
}

impl ObjectCloning for CountingForwarder {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self => self.inner, "clone receiver unavailable".into(); clone_object
    );

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.compose_calls.fetch_add(1, Ordering::SeqCst);
        for source in sources {
            assert!(source.key.starts_with("tenant-a/"));
            // An empty Vec with zero capacity proves no backing metadata allocation
            // survives in the forwarded descriptor (regardless of source metadata size).
            assert_eq!(source.application_metadata.capacity(), 0);
        }
        assert!(sources.iter().map(|source| source.mutation).eq([
            Some(ObjectMutation::Created),
            Some(ObjectMutation::Replaced),
        ]));
        let composed = self
            .inner
            .cloning()
            .unwrap()
            .compose_objects(domain, sources, target, condition, metadata)?;
        self.composed_key_ptr
            .store(composed.key.as_ptr() as usize, Ordering::SeqCst);
        Ok(composed)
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
        .unwrap()
        .into_info();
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

#[test]
fn scoped_native_compose_keeps_receipts_and_validation_without_metadata_copies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scoped-native-compose.img");
    let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
    let forwarder = CountingForwarder::new(pool.offline_user_objects());
    let scoped = ScopedObjects::tenant(forwarder.clone(), "tenant-a").unwrap();
    let dataset = DatasetId(2);
    let metadata = vec![0xA5; MAX_META_BYTES];
    let a = scoped
        .put_object_bytes(dataset, "a", b"first", ObjectCondition::Missing, &metadata)
        .unwrap()
        .into_info();
    scoped
        .put_object_bytes(
            dataset,
            "b",
            b"previous",
            ObjectCondition::Missing,
            &metadata,
        )
        .unwrap()
        .into_info();
    let b = scoped
        .put_object_bytes(dataset, "b", b"second", ObjectCondition::Any, &metadata)
        .unwrap()
        .into_info();
    assert_eq!(a.mutation, Some(ObjectMutation::Created));
    assert_eq!(b.mutation, Some(ObjectMutation::Replaced));
    let clone = scoped.cloning().unwrap();
    let domain = clone.domain_id();

    let mut boundary = a.clone();
    boundary.key = "x".repeat(MAX_OBJECT_KEY_BYTES - "tenant-a/".len());
    let sources = [boundary, b.clone()];
    let composed = clone
        .compose_objects(
            domain,
            &sources,
            "joined",
            ObjectCondition::Missing,
            b"target",
        )
        .unwrap();
    assert_eq!(composed.key, "joined");
    assert_eq!(
        composed.key.as_ptr() as usize,
        forwarder.composed_key_ptr.load(Ordering::SeqCst),
        "stripping the scope must reuse the owned result key allocation"
    );
    assert_eq!(composed.application_metadata, b"target");
    let mut body = Vec::new();
    scoped
        .get_range(&composed, 0, composed.size, &mut body)
        .unwrap();
    assert_eq!(body, b"firstsecond");
    assert_eq!(sources[0].application_metadata, metadata);
    assert_eq!(sources[1].application_metadata, metadata);

    let mut invalid = a.clone();
    invalid.key = "x".repeat(MAX_OBJECT_KEY_BYTES - "tenant-a/".len() + 1);
    let compose = |inputs: &[ObjectInfo]| {
        clone.compose_objects(domain, inputs, "rejected", ObjectCondition::Missing, &[])
    };
    assert!(matches!(compose(&[]), Err(Error::InvalidArgument(_))));
    assert!(matches!(
        compose(&[invalid.clone()]),
        Err(Error::InvalidArgument(_))
    ));
    invalid.key.clear();
    assert!(matches!(
        compose(&[invalid]),
        Err(Error::InvalidArgument(_))
    ));
    let mut system = b.clone();
    system.dataset_id = SYSTEM_DATASET;
    assert!(matches!(
        compose(&[a.clone(), system]),
        Err(Error::NotFound)
    ));
    assert_eq!(forwarder.compose_calls.load(Ordering::SeqCst), 1);

    let mut different_dataset = b.clone();
    different_dataset.dataset_id = DatasetId(3);
    assert!(matches!(
        compose(&[a.clone(), different_dataset]),
        Err(Error::InvalidArgument(_))
    ));
    let mut file = b.clone();
    file.reference = ObjectReference::File(FileReference {
        export_id: [0; 16],
        inode: 1,
        generation: 1,
        change: 1,
    });
    assert!(matches!(
        compose(&[a.clone(), file]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        scoped.head_object(dataset, "rejected"),
        Err(Error::NotFound)
    ));

    // Clone, unlike compose, must still forward the complete source descriptor.
    let cloned = clone
        .clone_object(domain, &a, "cloned", ObjectCondition::Missing, b"clone")
        .unwrap();
    assert_eq!(cloned.application_metadata, b"clone");
    let mut stale = a.clone();
    stale.version.0[0] ^= 1;
    assert!(matches!(
        clone.clone_object(domain, &stale, "stale", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    stale.version = a.version;
    stale.application_metadata[0] ^= 1;
    assert!(matches!(
        clone.clone_object(domain, &stale, "stale", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        scoped.head_object(dataset, "stale"),
        Err(Error::NotFound)
    ));
}
