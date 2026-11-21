use contracts::{
    MetadataPort, ObjectService,
    routing::{OwnerMap, ShardId},
    shard::{self, ReadRequest},
};
use model::{DatasetId, Error, ObjectCondition};
use node::{ObjectRange, RangeObjects};
use std::sync::Arc;

const DATASET: DatasetId = DatasetId(7);

struct Fixture {
    _directory: tempfile::TempDir,
    left: Arc<dyn ObjectService>,
    right: Arc<dyn ObjectService>,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let owner = |name| {
            pool::Pool::create_image(
                directory.path().join(name),
                128 << 20,
                volume::Limits::default(),
            )
            .unwrap()
            .user_objects()
        };
        Self {
            left: owner("left"),
            right: owner("right"),
            _directory: directory,
        }
    }

    fn routed(&self, epoch: u64, boundary: &str) -> RangeObjects {
        RangeObjects::new(
            DATASET,
            vec![range("", 0), range(boundary, 1)],
            Arc::new(
                OwnerMap::new(
                    epoch,
                    [
                        (ShardId(0), self.left.clone()),
                        (ShardId(1), self.right.clone()),
                    ],
                )
                .unwrap(),
            ),
        )
        .unwrap()
    }
}

fn range(start: &str, shard: u32) -> ObjectRange {
    ObjectRange {
        start: start.to_owned(),
        shard: ShardId(shard),
    }
}

#[test]
fn routes_conditional_writes_to_independent_pools_and_keeps_an_open_read_pinned() {
    let fixture = Fixture::new();
    let routed = fixture.routed(1, "m");
    let left = routed
        .put_object_bytes(DATASET, "alpha", b"left", ObjectCondition::Missing, b"meta")
        .unwrap();
    let right = routed
        .put_object_bytes(DATASET, "mango", b"right", ObjectCondition::Missing, &[])
        .unwrap();
    assert_eq!(fixture.left.head_object(DATASET, "alpha").unwrap(), left);
    assert_eq!(fixture.right.head_object(DATASET, "mango").unwrap(), right);
    assert!(matches!(
        fixture.left.head_object(DATASET, "mango"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        fixture.right.head_object(DATASET, "alpha"),
        Err(Error::NotFound)
    ));

    let routed: Arc<dyn ObjectService> = Arc::new(routed);
    let pinned = shard::read(
        &routed,
        ReadRequest {
            dataset: DATASET,
            key: "mango",
            expected_version: Some(right.version),
        },
    )
    .unwrap();
    routed
        .put_object_bytes(
            DATASET,
            "mango",
            b"updated",
            ObjectCondition::Version(right.version),
            &[],
        )
        .unwrap();
    let mut original = Vec::new();
    pinned.body.copy(0, right.size, &mut original).unwrap();
    assert_eq!(original, b"right");
    assert!(matches!(
        routed.delete_object(DATASET, "mango", ObjectCondition::Version(right.version)),
        Err(Error::Conflict(_))
    ));

    assert!(routed.rename_object(DATASET, "alpha", "omega").is_err());
    assert_eq!(routed.head_object(DATASET, "alpha").unwrap(), left);
    assert!(matches!(
        routed.head_object(DATASET, "omega"),
        Err(Error::NotFound)
    ));
}

#[test]
fn independent_journaled_ranges_acknowledge_and_checkpoint_while_peer_writer_is_held()
-> model::Result<()> {
    use std::{sync::mpsc, thread, time::Duration};

    let directory = tempfile::tempdir()?;
    let left_path = directory.path().join("left");
    let right_path = directory.path().join("right");
    let limits = volume::Limits {
        memory_bytes: 16 << 20,
        ..Default::default()
    };
    let create = |path: &std::path::Path| {
        let mut pool = pool::Pool::create_image(path, 128 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        Ok::<_, Error>(pool)
    };
    let left = create(&left_path)?;
    let right = create(&right_path)?;
    let left_store = left.raw_store();
    let right_store = right.raw_store();
    assert_ne!(left_store.id(), right_store.id());
    assert_eq!(
        left_store.limits().memory_bytes + right_store.limits().memory_bytes,
        32 << 20
    );
    let route = |left: &pool::Pool, right: &pool::Pool| {
        RangeObjects::new(
            DATASET,
            vec![range("", 0), range("p/m", 1)],
            Arc::new(OwnerMap::new(
                1,
                [
                    (ShardId(0), left.user_objects()),
                    (ShardId(1), right.user_objects()),
                ],
            )?),
        )
    };
    let routed = route(&left, &right)?;
    let left_generation = left_store.generation()?;
    let right_generation = right_store.generation()?;
    let left_body = vec![7; 1 << 20];
    let right_body = vec![9; 1 << 20];
    let tail_body = vec![11; 1 << 20];
    let left_ack = routed.put_object_bytes(
        DATASET,
        "p/a",
        &left_body,
        ObjectCondition::Missing,
        b"left",
    )?;
    assert_eq!(left_store.generation()?, left_generation);

    let mut left_writer = left_store.begin_write()?;
    left_writer.put(b"uncommitted-left-only", b"discard")?;
    let (right_ack, tail_ack) = thread::scope(|scope| {
        let (send, receive) = mpsc::sync_channel(1);
        let (routed, right, right_store) = (&routed, &right, &right_store);
        let (left_body, right_body, tail_body) = (&left_body, &right_body, &tail_body);
        let worker = scope.spawn(move || {
            let result = (|| -> model::Result<_> {
                let first = routed.put_object_bytes(
                    DATASET,
                    "p/m",
                    left_body,
                    ObjectCondition::Missing,
                    b"before CAS",
                )?;
                let updated = routed.put_object_bytes(
                    DATASET,
                    "p/m",
                    right_body,
                    ObjectCondition::Version(first.version),
                    b"right",
                )?;
                assert!(matches!(
                    routed.put_object_bytes(
                        DATASET,
                        "p/m",
                        b"stale",
                        ObjectCondition::Version(first.version),
                        &[]
                    ),
                    Err(Error::Conflict(_))
                ));
                assert_eq!(right_store.generation()?, right_generation);
                assert!(matches!(
                    right.metadata().head(DATASET, "p/m"),
                    Err(Error::NotFound)
                ));
                assert_eq!(right.checkpoint_object_journal()?, 2);
                assert_eq!(right_store.generation()?, right_generation + 1);
                let tail = routed.put_object_bytes(
                    DATASET,
                    "p/z",
                    tail_body,
                    ObjectCondition::Missing,
                    b"unprojected",
                )?;
                assert_eq!(right_store.generation()?, right_generation + 1);
                Ok((updated, tail))
            })();
            send.send(result).unwrap();
        });
        let result = receive.recv_timeout(Duration::from_secs(5));
        left_writer.abort()?;
        worker.join().unwrap();
        result.expect("right ACKs and checkpoint complete while left writer is held")
    })?;
    assert_eq!(left_store.generation()?, left_generation);
    assert!(left_store.get(b"uncommitted-left-only")?.is_none());
    assert!(matches!(
        left.metadata().head(DATASET, "p/a"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        right.metadata().head(DATASET, "p/z"),
        Err(Error::NotFound)
    ));
    drop((routed, left_store, right_store, left, right));

    let left = pool::Pool::open(&[left_path], limits.clone())?;
    let right = pool::Pool::open(&[right_path], limits)?;
    assert_eq!(left.raw_store().generation()?, left_generation + 1);
    assert_eq!(right.raw_store().generation()?, right_generation + 2);
    let routed = route(&left, &right)?;
    for (info, body) in [
        (&left_ack, &left_body),
        (&right_ack, &right_body),
        (&tail_ack, &tail_body),
    ] {
        assert_eq!(&routed.head_object(DATASET, &info.key)?, info);
        let mut actual = Vec::new();
        routed.get_range(info, 0, info.size, &mut actual)?;
        assert_eq!(&actual, body);
    }
    assert!(matches!(
        left.user_objects().head_object(DATASET, "p/m"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        right.user_objects().head_object(DATASET, "p/a"),
        Err(Error::NotFound)
    ));
    let first = routed.list_objects(DATASET, "p/", None, 1)?;
    assert_eq!(first.objects, [left_ack]);
    assert_eq!(first.next_cursor.as_deref(), Some("p/a"));
    let rest = routed.list_objects(DATASET, "p/", first.next_cursor.as_deref(), 2)?;
    assert_eq!(rest.objects, [right_ack, tail_ack]);
    assert_eq!(rest.next_cursor, None);
    left.drain(Duration::from_secs(1))?;
    right.drain(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn logical_list_cursor_survives_a_map_change_and_counts_only_matching_keys() {
    let fixture = Fixture::new();
    let old = fixture.routed(1, "p/m");
    for key in ["a", "p/a", "p/m", "p/z", "p0"] {
        old.put_object_bytes(DATASET, key, b"file", ObjectCondition::Missing, &[])
            .unwrap();
    }
    let first = old.list_objects(DATASET, "p/", None, 1).unwrap();
    assert_eq!(first.objects[0].key, "p/a");
    assert_eq!(first.next_cursor.as_deref(), Some("p/a"));

    // The range edge slides through an empty interval; the logical cursor is independent.
    let new = fixture.routed(2, "p/l");
    assert_eq!(new.epoch(), 2);
    let page = new
        .list_objects(DATASET, "p/", first.next_cursor.as_deref(), 2)
        .unwrap();
    assert_eq!(
        page.objects
            .iter()
            .map(|object| object.key.as_str())
            .collect::<Vec<_>>(),
        ["p/m", "p/z"]
    );
    assert_eq!(page.next_cursor, None);
    let empty = new.list_objects(DATASET, "p/", Some("p0"), 1).unwrap();
    assert!(empty.objects.is_empty());
    assert!(empty.next_cursor.is_none());

    // A later range may exist without containing any more keys.
    let final_page = new.list_objects(DATASET, "a", None, 1).unwrap();
    assert_eq!(final_page.objects[0].key, "a");
    assert!(final_page.next_cursor.is_none());
}

#[test]
fn rejects_incomplete_or_out_of_range_owner_routes() {
    let fixture = Fixture::new();
    let owners = Arc::new(
        OwnerMap::new(
            1,
            [
                (ShardId(0), fixture.left.clone()),
                (ShardId(1), fixture.right.clone()),
            ],
        )
        .unwrap(),
    );
    for ranges in [
        vec![],
        vec![range("m", 0)],
        vec![range("", 0), range("m", 99)],
        vec![range("", 0), range("m", 0)],
        vec![range("", 0), range("", 1)],
    ] {
        assert!(RangeObjects::new(DATASET, ranges, owners.clone()).is_err());
    }

    let routed = fixture.routed(1, "m");
    fixture
        .right
        .put_object_bytes(
            DATASET,
            "alpha",
            b"wrong owner",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(matches!(
        routed.list_objects(DATASET, "", None, 4),
        Err(Error::Corruption(_))
    ));
    // Prefix-restricted queries seek directly to the matching shard.
    assert!(
        routed
            .list_objects(DATASET, "a", None, 4)
            .unwrap()
            .objects
            .is_empty()
    );
}
