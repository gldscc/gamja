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

    // Logical list cursor survives map epoch change, and incomplete/out-of-range routes fail closed.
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
    for bad in [
        vec![],
        vec![range("m", 0)],
        vec![range("", 0), range("m", 99)],
        vec![range("", 0), range("m", 0)],
        vec![range("", 0), range("", 1)],
    ] {
        assert!(RangeObjects::new(DATASET, bad, owners.clone()).is_err());
    }
    let page1 = routed.list_objects(DATASET, "", None, 1).unwrap();
    assert_eq!(page1.next_cursor.as_deref(), Some("alpha"));
    let shifted = fixture.routed(2, "l");
    assert_eq!(shifted.epoch(), 2);
    let page2 = shifted
        .list_objects(DATASET, "", page1.next_cursor.as_deref(), 4)
        .unwrap();
    assert_eq!(
        page2
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        ["mango"]
    );
    fixture
        .right
        .put_object_bytes(
            DATASET,
            "aardvark",
            b"wrong owner",
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(matches!(
        routed.list_objects(DATASET, "", None, 4),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn independent_ranges_commit_while_peer_writer_is_held() -> model::Result<()> {
    use std::{sync::mpsc, thread, time::Duration};

    let directory = tempfile::tempdir()?;
    let left_path = directory.path().join("left");
    let right_path = directory.path().join("right");
    let limits = volume::Limits::for_memory_budget(16 << 20)?;
    let create = |path: &std::path::Path| pool::Pool::create_image(path, 128 << 20, limits.clone());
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
    assert_eq!(left_store.generation()?, left_generation + 1);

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
                assert_eq!(right_store.generation()?, right_generation + 2);
                assert_eq!(
                    right.metadata().head(DATASET, "p/m")?.generation,
                    updated.generation
                );
                let tail = routed.put_object_bytes(
                    DATASET,
                    "p/z",
                    tail_body,
                    ObjectCondition::Missing,
                    b"tail",
                )?;
                assert_eq!(right_store.generation()?, right_generation + 3);
                Ok((updated, tail))
            })();
            send.send(result).unwrap();
        });
        let result = receive.recv_timeout(Duration::from_secs(5));
        left_writer.abort()?;
        worker.join().unwrap();
        result.expect("right commits complete while left writer is held")
    })?;
    assert_eq!(left_store.generation()?, left_generation + 1);
    assert!(left_store.get(b"uncommitted-left-only")?.is_none());
    assert_eq!(
        left.metadata().head(DATASET, "p/a")?.generation,
        left_ack.generation
    );
    assert_eq!(
        right.metadata().head(DATASET, "p/z")?.generation,
        tail_ack.generation
    );
    drop((routed, left_store, right_store, left, right));

    let left = pool::Pool::open(&[left_path], limits.clone())?;
    let right = pool::Pool::open(&[right_path], limits)?;
    assert_eq!(left.raw_store().generation()?, left_generation + 1);
    assert_eq!(right.raw_store().generation()?, right_generation + 3);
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
