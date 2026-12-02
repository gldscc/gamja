#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::{Pool, test_support::create_image};
use contracts::ObjectService;
use std::sync::Arc;
use volume::{
    Limits,
    device::{FaultAction, FaultInjection},
};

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
    let ds = DatasetId(2);
    let (first, second) = (
        service.blob.encode_small(ds, bodies[0]).unwrap(),
        service.blob.encode_small(ds, bodies[1]).unwrap(),
    );
    let queue = service.publications.as_ref().unwrap();
    let [_first, _second] = [queue.enter(), queue.enter()];
    let (reply, waiting_reply) = mpsc::sync_channel(1);
    *queue.waiting.lock().unwrap() = Some(Waiting {
        ticket: 0,
        dataset: ds,
        key: "first".into(),
        metadata: b"attribute-a".to_vec(),
        encoded: first,
        reply,
        _memory: service.blob.store().reserve_memory(1024).unwrap(),
    });
    let result = queue.publish(
        service,
        NativeObjectTarget {
            dataset: ds,
            key: "second",
            condition: ObjectCondition::Any,
            metadata: b"attribute-b",
        },
        second,
    );
    assert!(queue.waiting.lock().unwrap().is_none());
    [waiting_reply.recv().unwrap(), result].map(|r| match r {
        Publication::Done(res) => res,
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
    let refs = bodies.each_ref().map(Vec::as_slice);
    let good = create_image(dir.path(), "good.img", 64 << 20, Limits::default()).unwrap();
    let pool = Pool::open(std::slice::from_ref(&good), Limits::default()).unwrap();
    let store = pool.raw_store();
    {
        let mut tx = store.begin_write().unwrap();
        tx.inject_fault(None).unwrap();
        tx.abort().unwrap();
    }

    let svc = service(&pool);
    {
        let queue = svc.publications.as_ref().unwrap();
        let [_cur, _peer] = [queue.enter(), queue.enter()];
        let encoded = svc.blob.encode_small(DatasetId(2), b"data").unwrap();
        let before = store.generation().unwrap();
        let res = queue.publish(
            &svc,
            NativeObjectTarget {
                dataset: DatasetId(2),
                key: "independent",
                condition: ObjectCondition::Any,
                metadata: &[],
            },
            encoded,
        );
        assert!(
            matches!(res, Publication::Single(e) if e.logical_bytes() == 4)
                && queue.waiting.lock().unwrap().is_none()
                && store.generation().unwrap() == before
        );
    }
    let start = store.generation().unwrap();
    let [first, second] = publish(&svc, refs).map(Result::unwrap);
    assert_eq!(store.generation().unwrap(), start + 1);
    assert_body(&svc, &first, &bodies[0], b"attribute-a");
    assert_body(&svc, &second, &bodies[1], b"attribute-b");
    drop(svc);
    pool.drain(Duration::from_secs(1)).unwrap();
    let final_flush = store
        .maintenance(|access| Ok(access.group().io_events()))
        .unwrap()
        - 5;

    let fault_path = create_image(dir.path(), "fault.img", 64 << 20, Limits::default()).unwrap();
    let pool = Pool::open(std::slice::from_ref(&fault_path), Limits::default()).unwrap();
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
    let svc = service(&pool);
    for r in publish(&svc, refs) {
        assert!(matches!(r, Err(Error::OutcomeUnknown(_))), "{r:?}");
    }
    drop((svc, pool));

    let reopened = Pool::open(&[fault_path], Limits::default()).unwrap();
    let service = reopened.user_objects();
    let ds = DatasetId(2);
    match (
        service.head_object(ds, "first"),
        service.head_object(ds, "second"),
    ) {
        (Ok(first), Ok(second)) => {
            assert_body(service.as_ref(), &first, &bodies[0], b"attribute-a");
            assert_body(service.as_ref(), &second, &bodies[1], b"attribute-b");
        }
        (Err(Error::NotFound), Err(Error::NotFound)) => {}
        result => panic!("incomplete paired publication {result:?}"),
    }
}

#[test]
fn publications_is_cache_line_padded_and_handles_concurrent_puts() {
    assert_eq!(
        std::mem::align_of::<Publications>(),
        model::CACHE_LINE_ALIGN
    );
    assert!(std::mem::size_of::<Publications>() >= 3 * model::CACHE_LINE_ALIGN);

    let dir = tempfile::tempdir().unwrap();
    let img = create_image(dir.path(), "pub-stress.img", 64 << 20, Limits::default()).unwrap();
    let pool = Pool::open(&[img], Limits::default()).unwrap();
    let svc = Arc::new(service(&pool));
    let ds = DatasetId(9);
    // NativeBlob caps simultaneous active operations at 4.
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(4);
        for tid in 0..4usize {
            let svc = Arc::clone(&svc);
            let barrier = &barrier;
            handles.push(scope.spawn(move || {
                barrier.wait();
                for i in 0..12usize {
                    let key = format!("t{tid}/obj-{i}");
                    let meta = format!("meta-{tid}-{i}");
                    let data = vec![(tid * 17 + i) as u8; 4096];
                    let info = svc
                        .put_object_bytes(ds, &key, &data, ObjectCondition::Any, meta.as_bytes())
                        .unwrap();
                    assert_body(svc.as_ref(), &info, &data, meta.as_bytes());
                }
            }));
        }
        for h in handles {
            h.join().expect("publication stress worker panicked");
        }
    });
}
