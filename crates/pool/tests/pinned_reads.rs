use contracts::frames::{FrameCredit, FrameSink};
use model::{Error, ObjectCondition};
use pool::Pool;
use std::time::Duration;

fn input(size: usize) -> Vec<u8> {
    let mut seed = 91u64;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}
#[test]
fn native_role_read_describes_once_and_keeps_the_selected_body_after_overwrite_and_delete() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("pool.img"),
        512 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.protocol_objects("pinned").unwrap();
    let other = pool.protocol_objects("other").unwrap();
    let bytes = input(1024 * 1024);
    let source = service
        .put_object(
            pool::SYSTEM_DATASET,
            "source",
            &mut &bytes[..],
            ObjectCondition::Missing,
            b"original attrs",
        )
        .unwrap();
    let cloning = service.cloning().unwrap();
    let alias = cloning
        .clone_object(
            cloning.domain_id(),
            &source,
            "alias",
            ObjectCondition::Missing,
            b"alias attrs",
        )
        .unwrap();
    service
        .delete_object(pool::SYSTEM_DATASET, "source", ObjectCondition::Any)
        .unwrap();
    let store = pool.raw_store();
    let reads = store.telemetry().reads;
    let reply = service
        .open_read(pool::SYSTEM_DATASET, "alias")
        .unwrap()
        .unwrap();
    assert_eq!(
        store.telemetry().reads - reads,
        2,
        "one registry and one namespace row, no operation lookup"
    );
    assert_eq!(reply.object, alias);
    assert_eq!(reply.object.key, "alias");
    assert_eq!(store.activity().read_views, 1);
    service
        .put_object(
            pool::SYSTEM_DATASET,
            "alias",
            &mut &b"replacement"[..],
            ObjectCondition::Any,
            b"new attrs",
        )
        .unwrap();
    service
        .delete_object(pool::SYSTEM_DATASET, "alias", ObjectCondition::Any)
        .unwrap();
    assert!(matches!(
        other.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
        Err(Error::NotFound)
    ));
    let mut actual = Vec::new();
    reply.body.copy(0, reply.object.size, &mut actual).unwrap();
    assert_eq!(actual, bytes);
    assert_eq!(store.activity().read_views, 0);
    assert!(matches!(
        service.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
        Err(Error::NotFound)
    ));
    assert!(
        pool.user_objects()
            .open_read(pool::SYSTEM_DATASET, "alias")
            .unwrap()
            .is_err()
    );
    assert_eq!(store.activity().read_views, 0);
}

struct LastFrame {
    store: std::sync::Arc<volume::Store>,
    last: Option<bytes::Bytes>,
    seen: usize,
    peak_views: usize,
}
impl FrameSink for LastFrame {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> model::Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: bytes::Bytes) -> model::Result<()> {
        self.peak_views = self.peak_views.max(self.store.activity().read_views);
        self.seen += bytes.len();
        self.last = Some(bytes);
        Ok(())
    }
    fn push_copy(&mut self, _: FrameCredit, _: &[u8]) -> model::Result<()> {
        panic!("native pinned frame path must not copy into sink")
    }
}
#[test]
fn body_and_last_frame_keep_one_snapshot_pin_and_two_view_cap_through_drain_and_gc() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    {
        let pool = Pool::create_image(
            &path,
            512 << 20,
            volume::Limits {
                max_read_views: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let service = pool.protocol_objects("frames").unwrap();
        let bytes = input(400000);
        service
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &bytes[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let store = pool.raw_store();
        let reply = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert_eq!(store.activity().read_views, 1);
        let mut sink = LastFrame {
            store: store.clone(),
            last: None,
            seen: 0,
            peak_views: 0,
        };
        assert!(reply.body.supports_frames());
        reply.body.frames(0, reply.object.size, &mut sink).unwrap();
        assert_eq!(sink.seen, bytes.len());
        assert_eq!(sink.peak_views, 2);
        assert_eq!(store.activity().read_views, 1);
        assert!(pool.drain(Duration::from_millis(5)).is_err());
        let retained = store.budget_stats().used_bytes;
        drop(sink.last.take());
        assert_eq!(store.activity().read_views, 0);
        assert!(
            retained - store.budget_stats().used_bytes >= 2 * 1024 * 1024,
            "the last frame retains the original shared read reservation"
        );
        drop(sink);
        pool.drain(Duration::from_secs(1)).unwrap();
        pool::gc::sweep_indexed(&pool).unwrap();
    }
    let pool = Pool::open(
        &[path],
        volume::Limits {
            max_read_views: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let reply = pool
        .protocol_objects("frames")
        .unwrap()
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    let mut actual = Vec::new();
    reply.body.copy(0, reply.object.size, &mut actual).unwrap();
    assert_eq!(actual, input(400000));
}
#[test]
fn one_view_copy_can_finish_after_drain_starts_and_invalid_ranges_release_the_body() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("pool.img"),
        256 << 20,
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let service = pool.protocol_objects("one-view").unwrap();
    service
        .put_object(
            pool::SYSTEM_DATASET,
            "data",
            &mut &b"selected bytes"[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let mut output = Vec::new();
    let bad = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    assert!(matches!(
        bad.body.copy(u64::MAX, 1, &mut output),
        Err(Error::InvalidArgument(_))
    ));
    assert!(output.is_empty());
    assert_eq!(pool.raw_store().activity().read_views, 0);
    let reply = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    assert!(!reply.body.supports_frames());
    assert!(pool.drain(Duration::from_millis(5)).is_err());
    reply.body.copy(2, 5, &mut output).unwrap();
    assert_eq!(output, b"lecte");
    assert_eq!(pool.raw_store().activity().read_views, 0);
    pool.drain(Duration::from_secs(1)).unwrap();
}

#[test]
fn selected_body_rejects_a_receipt_stage_mismatch_before_any_output() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("bad.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.protocol_objects("bad-stage").unwrap();
    let object = service
        .put_object(
            pool::SYSTEM_DATASET,
            "data",
            &mut &b"body"[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let model::ObjectReference::Blob(receipt) = object.reference else {
        panic!()
    };
    let mut key = pool::blob::PREFIX.to_vec();
    key.push(b's');
    key.extend(receipt.dataset_id.0.to_be_bytes());
    key.extend(receipt.operation_id.0.to_be_bytes());
    pool.raw_store()
        .transaction(|tx| {
            let mut bytes = tx.get(&key)?.unwrap().to_vec();
            bytes[29] ^= 1;
            tx.put(&key, &bytes)
        })
        .unwrap();
    let reply = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    let mut output = Vec::new();
    assert!(matches!(
        reply.body.copy(0, reply.object.size, &mut output),
        Err(Error::Corruption(_))
    ));
    assert!(output.is_empty());
    assert_eq!(pool.raw_store().activity().read_views, 0);
}
