use contracts::{
    MetadataPort, ObjectService,
    routing::{OwnerMap, ShardId},
    shard::{self, ReadRequest},
};
use model::{DatasetId, Error, ObjectCondition};
use node::{ObjectRange, RangeObjects};
use std::sync::Arc;

const DATASET: DatasetId = DatasetId(7);

fn range(start: &str, shard: u32) -> ObjectRange {
    ObjectRange {
        start: start.to_owned(),
        shard: ShardId(shard),
    }
}

fn route_pair(
    epoch: u64,
    boundary: &str,
    left: Arc<dyn ObjectService>,
    right: Arc<dyn ObjectService>,
) -> model::Result<RangeObjects> {
    RangeObjects::new(
        DATASET,
        vec![range("", 0), range(boundary, 1)],
        Arc::new(OwnerMap::new(
            epoch,
            [(ShardId(0), left), (ShardId(1), right)],
        )?),
    )
}

#[test]
fn routes_conditional_writes_to_independent_pools_and_keeps_an_open_read_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let mk = |n| {
        pool::Pool::create_image(dir.path().join(n), 128 << 20, volume::Limits::default())
            .unwrap()
            .user_objects()
    };
    let (l_svc, r_svc) = (mk("left"), mk("right"));
    let routed: Arc<dyn ObjectService> =
        Arc::new(route_pair(1, "m", l_svc.clone(), r_svc.clone()).unwrap());

    let left = routed
        .put_object_bytes(DATASET, "alpha", b"left", ObjectCondition::Missing, b"meta")
        .unwrap();
    let right = routed
        .put_object_bytes(DATASET, "mango", b"right", ObjectCondition::Missing, &[])
        .unwrap();
    assert_eq!(
        (
            l_svc.head_object(DATASET, "alpha").unwrap(),
            r_svc.head_object(DATASET, "mango").unwrap()
        ),
        (left.clone(), right.clone())
    );
    assert!(matches!(
        l_svc.head_object(DATASET, "mango"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        r_svc.head_object(DATASET, "alpha"),
        Err(Error::NotFound)
    ));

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
    let mut orig = Vec::new();
    pinned.body.copy(0, right.size, &mut orig).unwrap();
    assert_eq!(orig, b"right");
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

    // Invalid range maps fail closed; logical cursor survives epoch shift; misplaced key fails closed.
    let owners = Arc::new(
        OwnerMap::new(
            1,
            [(ShardId(0), l_svc.clone()), (ShardId(1), r_svc.clone())],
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
    let p1 = routed.list_objects(DATASET, "", None, 1).unwrap();
    assert_eq!(p1.next_cursor.as_deref(), Some("alpha"));
    let shifted = route_pair(2, "l", l_svc, r_svc.clone()).unwrap();
    assert_eq!(shifted.epoch(), 2);
    let p2 = shifted
        .list_objects(DATASET, "", p1.next_cursor.as_deref(), 4)
        .unwrap();
    assert_eq!(
        p2.objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        ["mango"]
    );
    r_svc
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
    let dir = tempfile::tempdir()?;
    let (lp, rp) = (dir.path().join("left"), dir.path().join("right"));
    let lim = volume::Limits::for_memory_budget(16 << 20)?;
    let (left, right) = (
        pool::Pool::create_image(&lp, 128 << 20, lim.clone())?,
        pool::Pool::create_image(&rp, 128 << 20, lim.clone())?,
    );
    let (ls, rs) = (left.raw_store(), right.raw_store());
    assert_ne!(ls.id(), rs.id());
    assert_eq!(
        ls.limits().memory_bytes + rs.limits().memory_bytes,
        32 << 20
    );
    let routed = route_pair(1, "p/m", left.user_objects(), right.user_objects())?;
    let (lg, rg) = (ls.generation()?, rs.generation()?);
    let (lb, rb, tb) = (vec![7; 1 << 20], vec![9; 1 << 20], vec![11; 1 << 20]);
    let l_ack = routed.put_object_bytes(DATASET, "p/a", &lb, ObjectCondition::Missing, b"left")?;
    assert_eq!(ls.generation()?, lg + 1);

    let mut lw = ls.begin_write()?;
    lw.put(b"uncommitted-left-only", b"discard")?;
    let (r_ack, t_ack) = thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel(1);
        let (routed, right, rs, lb, rb, tb) = (&routed, &right, &rs, &lb, &rb, &tb);
        let worker = scope.spawn(move || {
            let res = (|| -> model::Result<_> {
                let first = routed.put_object_bytes(
                    DATASET,
                    "p/m",
                    lb,
                    ObjectCondition::Missing,
                    b"before CAS",
                )?;
                let upd = routed.put_object_bytes(
                    DATASET,
                    "p/m",
                    rb,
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
                assert_eq!(
                    (
                        rs.generation()?,
                        right.metadata().head(DATASET, "p/m")?.generation
                    ),
                    (rg + 2, upd.generation)
                );
                let tail = routed.put_object_bytes(
                    DATASET,
                    "p/z",
                    tb,
                    ObjectCondition::Missing,
                    b"tail",
                )?;
                assert_eq!(rs.generation()?, rg + 3);
                Ok((upd, tail))
            })();
            tx.send(res).unwrap();
        });
        let res = rx.recv_timeout(Duration::from_secs(5));
        lw.abort()?;
        worker.join().unwrap();
        res.expect("right commits complete while left writer is held")
    })?;
    assert_eq!(ls.generation()?, lg + 1);
    assert!(ls.get(b"uncommitted-left-only")?.is_none());
    assert_eq!(
        (
            left.metadata().head(DATASET, "p/a")?.generation,
            right.metadata().head(DATASET, "p/z")?.generation
        ),
        (l_ack.generation, t_ack.generation)
    );
    drop((routed, ls, rs, left, right));

    let (left, right) = (
        pool::Pool::open(&[lp], lim.clone())?,
        pool::Pool::open(&[rp], lim)?,
    );
    assert_eq!(
        (
            left.raw_store().generation()?,
            right.raw_store().generation()?
        ),
        (lg + 1, rg + 3)
    );
    let routed = route_pair(1, "p/m", left.user_objects(), right.user_objects())?;
    for (info, body) in [(&l_ack, &lb), (&r_ack, &rb), (&t_ack, &tb)] {
        assert_eq!(&routed.head_object(DATASET, &info.key)?, info);
        let mut act = Vec::new();
        routed.get_range(info, 0, info.size, &mut act)?;
        assert_eq!(&act, body);
    }
    assert!(matches!(
        left.user_objects().head_object(DATASET, "p/m"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        right.user_objects().head_object(DATASET, "p/a"),
        Err(Error::NotFound)
    ));
    let p1 = routed.list_objects(DATASET, "p/", None, 1)?;
    assert_eq!(
        (p1.objects.as_slice(), p1.next_cursor.as_deref()),
        ([l_ack].as_slice(), Some("p/a"))
    );
    let p2 = routed.list_objects(DATASET, "p/", p1.next_cursor.as_deref(), 2)?;
    assert_eq!(
        (p2.objects.as_slice(), p2.next_cursor.as_deref()),
        ([r_ack, t_ack].as_slice(), None)
    );
    left.drain(Duration::from_secs(1))?;
    right.drain(Duration::from_secs(1))?;
    Ok(())
}
