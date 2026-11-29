#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::Pool;
use contracts::ObjectService;
use std::path::Path;
use volume::{
    Limits,
    device::{FaultAction, FaultInjection},
};

fn create(path: &Path) -> Pool {
    Pool::create_image(path, 64 << 20, Limits::default()).unwrap()
}

fn service(pool: &Pool) -> SmallObjects {
    SmallObjects::new(
        pool.objects(),
        pool.metadata(),
        pool.blob(),
        crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES,
        true,
    )
}

fn payload(seed: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 1024 * 1024];
    blake3::Hasher::new()
        .update(seed)
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

fn publish(service: &SmallObjects, bodies: [&[u8]; 2]) -> [Result<ObjectInfo>; 2] {
    let dataset = DatasetId(2);
    let first = service.blob.encode_small(dataset, bodies[0]).unwrap();
    let second = service.blob.encode_small(dataset, bodies[1]).unwrap();
    let queue = service.publications.as_ref().unwrap();
    let [_first, _second] = [queue.enter(), queue.enter()];
    let (reply, waiting_reply) = mpsc::sync_channel(1);
    *queue.waiting.lock().unwrap() = Some(Waiting {
        ticket: 0,
        dataset,
        key: "first".into(),
        metadata: b"attribute-a".to_vec(),
        encoded: first,
        reply,
        _memory: service.blob.store().reserve_memory(1024).unwrap(),
    });
    let result = queue.publish(
        service,
        NativeObjectTarget {
            dataset,
            key: "second",
            condition: ObjectCondition::Any,
            metadata: b"attribute-b",
        },
        second,
    );
    assert!(queue.waiting.lock().unwrap().is_none());
    [waiting_reply.recv().unwrap(), result].map(|result| match result {
        Publication::Done(result) => result,
        Publication::Single(_) => panic!("expected a shared publication decision"),
    })
}

fn assert_body(service: &dyn ObjectService, object: &ObjectInfo, bytes: &[u8], metadata: &[u8]) {
    assert_eq!(object.application_metadata, metadata);
    let mut read = Vec::new();
    service
        .get_range(object, 0, object.size, &mut read)
        .unwrap();
    assert_eq!(read, bytes);
}

#[test]
fn paired_publication_acknowledges_one_root_and_recovers_both_objects_together() {
    let dir = tempfile::tempdir().unwrap();
    let bodies = [payload(b"first"), payload(b"second")];
    let references = bodies.each_ref().map(Vec::as_slice);
    let pool = create(&dir.path().join("good.img"));
    let store = pool.raw_store();
    {
        let mut tx = store.begin_write().unwrap();
        tx.inject_fault(None).unwrap();
        tx.abort().unwrap();
    }
    let service_ref = service(&pool);
    // Unmatched publication times out and returns its encoded payload without committing.
    {
        let queue = service_ref.publications.as_ref().unwrap();
        let [_current, _encoding_peer] = [queue.enter(), queue.enter()];
        let encoded = service_ref
            .blob
            .encode_small(DatasetId(2), b"data")
            .unwrap();
        let before = store.generation().unwrap();
        let result = queue.publish(
            &service_ref,
            NativeObjectTarget {
                dataset: DatasetId(2),
                key: "independent",
                condition: ObjectCondition::Any,
                metadata: &[],
            },
            encoded,
        );
        assert!(matches!(result, Publication::Single(encoded) if encoded.logical_bytes() == 4));
        assert!(queue.waiting.lock().unwrap().is_none());
        assert_eq!(store.generation().unwrap(), before);
    }
    let start = store.generation().unwrap();
    let [first, second] = publish(&service_ref, references).map(Result::unwrap);
    assert_eq!(store.generation().unwrap(), start + 1);
    assert_body(&service_ref, &first, &bodies[0], b"attribute-a");
    assert_body(&service_ref, &second, &bodies[1], b"attribute-b");
    drop(service_ref);
    pool.drain(Duration::from_secs(1)).unwrap();
    let final_flush = store
        .maintenance(|access| Ok(access.group().io_events()))
        .unwrap()
        - 5;

    let path = dir.path().join("fault.img");
    let pool = create(&path);
    {
        let store = pool.raw_store();
        let mut tx = store.begin_write().unwrap();
        tx.inject_fault(Some(FaultInjection {
            event: final_flush,
            action: FaultAction::FailAfter,
        }))
        .unwrap();
        tx.abort().unwrap();
    }
    let service_ref = service(&pool);
    for result in publish(&service_ref, references) {
        assert!(
            matches!(result, Err(Error::OutcomeUnknown(_))),
            "{result:?}"
        );
    }
    drop(service_ref);
    drop(pool);
    let reopened = Pool::open(&[path], Limits::default()).unwrap();
    let service = reopened.user_objects();
    let dataset = DatasetId(2);
    match (
        service.head_object(dataset, "first"),
        service.head_object(dataset, "second"),
    ) {
        (Ok(first), Ok(second)) => {
            assert_body(service.as_ref(), &first, &bodies[0], b"attribute-a");
            assert_body(service.as_ref(), &second, &bodies[1], b"attribute-b");
        }
        (Err(Error::NotFound), Err(Error::NotFound)) => {}
        result => panic!("incomplete paired publication {result:?}"),
    }
}
