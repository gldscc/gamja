use contracts::ObjectService;
use model::*;
use pool::Pool;
use std::io::Cursor;

fn bytes(size: usize) -> Vec<u8> {
    let mut seed = 17u64;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}
fn put(service: &dyn ObjectService, key: &str, body: &[u8]) -> ObjectInfo {
    service
        .put_object(
            DatasetId(7),
            key,
            &mut Cursor::new(body),
            ObjectCondition::Any,
            b"source-meta",
        )
        .unwrap()
}
fn read(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut body = Vec::new();
    service
        .get_range(object, 0, object.size, &mut body)
        .unwrap();
    body
}

#[test]
fn clone_publishes_one_root_without_payload_read_and_survives_source_delete_gc_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let expected = bytes(1024 * 1024);
    let target;
    {
        let pool = Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap();
        let service = pool.tenant_protocol_objects("clone-role").unwrap();
        let source = put(service.as_ref(), "source", &expected);
        let capability = service.cloning().unwrap();
        assert_eq!(capability.max_bytes(), pool::blob::MAX_SMALL_BYTES as u64);
        let generation = pool.raw_store().generation().unwrap();
        let counters = pool.raw_store().telemetry();
        target = capability
            .clone_object(
                capability.domain_id(),
                &source,
                "target",
                ObjectCondition::Missing,
                b"target-meta",
            )
            .unwrap();
        let read_bytes = pool.raw_store().telemetry().read_bytes - counters.read_bytes;
        eprintln!("1MiB native clone root_commits=1 Store-read-bytes={read_bytes}");
        assert_eq!(pool.raw_store().generation().unwrap(), generation + 1);
        assert!(
            read_bytes < 65536,
            "manifest clone must not read a1MiB payload: {read_bytes}"
        );
        assert_eq!(source.content_hash, target.content_hash);
        assert_ne!(
            source.reference, target.reference,
            "clone gets a fresh operation identity"
        );
        assert_eq!(service.head_object(DatasetId(7), "source").unwrap(), source);
        assert_eq!(target.application_metadata, b"target-meta");
        service
            .delete_object(
                DatasetId(7),
                "source",
                ObjectCondition::Version(source.version),
            )
            .unwrap();
        pool.drain(std::time::Duration::from_secs(1)).unwrap();
        pool::gc::collect(&pool, pool::gc::Options::default()).unwrap();
    }
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    let service = pool.tenant_protocol_objects("clone-role").unwrap();
    assert!(service.head_object(DatasetId(7), "source").is_err());
    assert_eq!(
        read(
            service.as_ref(),
            &service.head_object(DatasetId(7), "target").unwrap()
        ),
        expected
    );
    assert_eq!(service.head_object(DatasetId(7), "target").unwrap(), target);
}

#[test]
fn clone_publication_io_failure_does_not_consume_or_change_source() {
    use volume::device::{FaultAction, FaultInjection};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let source;
    {
        let pool = Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap();
        let service = pool.tenant_protocol_objects("failure").unwrap();
        source = put(service.as_ref(), "source", b"durable source");
        let store = pool.raw_store();
        let mut writer = store.begin_write().unwrap();
        writer
            .inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
        writer.abort().unwrap();
        let clone = service.cloning().unwrap();
        assert!(
            clone
                .clone_object(
                    clone.domain_id(),
                    &source,
                    "target",
                    ObjectCondition::Missing,
                    &[]
                )
                .is_err()
        );
    }
    let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
    let service = pool.tenant_protocol_objects("failure").unwrap();
    assert_eq!(service.head_object(DatasetId(7), "source").unwrap(), source);
    assert_eq!(read(service.as_ref(), &source), b"durable source");
    assert!(service.head_object(DatasetId(7), "target").is_err());
}

#[test]
fn clone_checks_exact_source_domain_scope_aba_and_target_conditions_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pool.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.tenant_protocol_objects("a").unwrap();
    let other = pool.tenant_protocol_objects("b").unwrap();
    let source = put(service.as_ref(), "source", b"body");
    let cap = service.cloning().unwrap();
    let generation = pool.raw_store().generation().unwrap();
    assert!(
        cap.clone_object(
            [9; 16],
            &source,
            "wrong-domain",
            ObjectCondition::Missing,
            &[]
        )
        .is_err()
    );
    assert!(
        other
            .cloning()
            .unwrap()
            .clone_object(
                cap.domain_id(),
                &source,
                "wrong-scope",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
    );
    let mut fabricated = source.clone();
    fabricated.size += 1;
    assert!(
        cap.clone_object(
            cap.domain_id(),
            &fabricated,
            "fabricated",
            ObjectCondition::Missing,
            &[]
        )
        .is_err()
    );
    assert_eq!(pool.raw_store().generation().unwrap(), generation);
    let target = cap
        .clone_object(
            cap.domain_id(),
            &source,
            "target",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(
        cap.clone_object(
            cap.domain_id(),
            &source,
            "target",
            ObjectCondition::Missing,
            &[]
        )
        .is_err()
    );
    put(service.as_ref(), "target", b"replacement");
    assert!(
        cap.clone_object(
            cap.domain_id(),
            &source,
            "target",
            ObjectCondition::Version(target.version),
            &[]
        )
        .is_err()
    );
    let replaced = cap
        .clone_object(
            cap.domain_id(),
            &source,
            "target",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    assert_eq!(read(service.as_ref(), &replaced), b"body");
    service
        .delete_object(DatasetId(7), "source", ObjectCondition::Any)
        .unwrap();
    let recreated = put(service.as_ref(), "source", b"body");
    assert_ne!(source.version, recreated.version);
    let generation = pool.raw_store().generation().unwrap();
    assert!(matches!(
        cap.clone_object(
            cap.domain_id(),
            &source,
            "stale",
            ObjectCondition::Missing,
            &[]
        ),
        Err(Error::Conflict(_))
    ));
    assert_eq!(pool.raw_store().generation().unwrap(), generation);
    assert!(service.head_object(DatasetId(7), "stale").is_err());
}
