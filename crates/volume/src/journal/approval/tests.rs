use super::*;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u128),
    File(u64, u64),
    Object(u64, u64, &'static str),
}

fn span(resource: Resource, start: u64, end: u64) -> Access<Resource> {
    Access {
        resource,
        start,
        end,
        write: true,
    }
}

#[test]
fn flush_includes_writes_whose_body_is_still_preparing() -> Result<()> {
    let mut schedule = Schedule::<_, (), 5>::new(0)?;
    let volume = Resource::Volume(17);
    let earlier = schedule.register([span(volume, 0, 8)])?;
    let disjoint = schedule.register([span(volume, 8, 16)])?;
    let flush = schedule.register([span(volume, 0, u64::MAX)])?;
    let later = schedule.register([span(volume, 16, 32)])?;
    let other = schedule.register([span(Resource::Volume(18), 0, 8)])?;
    for receipt in [disjoint, flush, later, other] {
        schedule.prepared(receipt, ())?;
    }

    assert_eq!(schedule.take_ready(), Some((disjoint, ())));
    assert_eq!(schedule.take_ready(), Some((other, ())));
    assert_eq!(schedule.take_ready(), None);
    schedule.finish(disjoint)?;
    assert_eq!(schedule.take_ready(), None);
    schedule.prepared(earlier, ())?;
    assert_eq!(schedule.take_ready(), Some((earlier, ())));
    schedule.finish(earlier)?;
    assert_eq!(schedule.take_ready(), Some((flush, ())));
    assert_eq!(schedule.take_ready(), None);
    schedule.finish(flush)?;
    assert_eq!(schedule.take_ready(), Some((later, ())));
    Ok(())
}

#[test]
fn full_keys_and_byte_ranges_control_publication_independently() -> Result<()> {
    let mut schedule = Schedule::<_, (), 5>::new(20)?;
    let file = Resource::File(1, 9);
    let pending = schedule.register([span(file, 0, 8)])?;
    let key = Resource::Object(9, 42, "key");
    let put = schedule.register([span(key, 0, 1)])?;
    let overwrite = schedule.register([span(key, 0, 1)])?;
    let colliding_hash = schedule.register([span(Resource::Object(9, 42, "other"), 0, 1)])?;
    let disjoint = schedule.register([span(file, 8, 16)])?;

    assert_eq!(pending.sequence(), 21);
    for receipt in [put, overwrite, colliding_hash, disjoint] {
        schedule.prepared(receipt, ())?;
    }
    assert_eq!(schedule.take_ready(), Some((put, ())));
    assert_eq!(schedule.take_ready(), Some((colliding_hash, ())));
    assert_eq!(schedule.take_ready(), Some((disjoint, ())));
    assert_eq!(schedule.take_ready(), None);
    assert!(schedule.cancel(put).is_err());
    schedule.finish(put)?;
    assert_eq!(schedule.take_ready(), Some((overwrite, ())));
    Ok(())
}

#[test]
fn canceled_waiter_clears_edges_before_its_slot_can_be_reused() -> Result<()> {
    let mut schedule = Schedule::<_, (), 3>::new(0)?;
    let volume = Resource::Volume(1);
    let first = schedule.register([span(volume, 0, 8)])?;
    let crosses = schedule.register([span(volume, 0, 16)])?;
    let last = schedule.register([span(volume, 8, 16)])?;
    schedule.prepared(first, ())?;
    schedule.prepared(last, ())?;
    assert_eq!(schedule.take_ready(), Some((first, ())));
    assert_eq!(schedule.take_ready(), None);
    schedule.cancel(crosses)?;
    let reused = schedule.register([span(volume, 8, 16)])?;
    assert!(schedule.prepared(crosses, ()).is_err());
    schedule.prepared(reused, ())?;
    assert_eq!(schedule.take_ready(), Some((last, ())));
    assert_eq!(schedule.take_ready(), None);
    schedule.finish(first)?;
    assert_eq!(schedule.take_ready(), None);
    schedule.finish(last)?;
    assert_eq!(schedule.take_ready(), Some((reused, ())));
    Ok(())
}

#[test]
fn independent_prepared_high_slot_has_a_turn_when_a_low_slot_recycles() -> Result<()> {
    let mut schedule = Schedule::<_, (), 2>::new(0)?;
    let low = Resource::Volume(1);
    let first = schedule.register([span(low, 0, 1)])?;
    let second = schedule.register([span(Resource::Volume(2), 0, 1)])?;
    schedule.prepared(first, ())?;
    schedule.prepared(second, ())?;
    assert_eq!(schedule.take_ready(), Some((first, ())));
    schedule.finish(first)?;
    let recycled = schedule.register([span(low, 0, 1)])?;
    schedule.prepared(recycled, ())?;
    assert_eq!(schedule.take_ready(), Some((second, ())));
    assert_eq!(schedule.take_ready(), Some((recycled, ())));
    Ok(())
}

#[test]
fn prepared_decision_stays_owned_by_its_schedules_receipt() -> Result<()> {
    let mut a = Schedule::<_, &str, 1>::new(0)?;
    let mut b = Schedule::<_, _, 1>::new(0)?;
    let a_receipt = a.register([span(Resource::Volume(1), 0, 1)])?;
    let b_receipt = b.register([span(Resource::Volume(2), 0, 1)])?;
    assert_eq!(a_receipt.sequence(), b_receipt.sequence());
    assert!(b.prepared(a_receipt, "wrong decision").is_err());
    assert_eq!(b.take_ready(), None);
    b.prepared(b_receipt, "immutable body location")?;
    assert_eq!(b.take_ready(), Some((b_receipt, "immutable body location")),);
    assert!(b.finish(a_receipt).is_err());
    b.finish(b_receipt)?;
    Ok(())
}

#[test]
fn reopening_merges_both_lanes_and_discards_an_unpublished_body() -> Result<()> {
    use crate::journal::{
        Shard,
        tests::{create_pool, reopen_pool},
    };
    use std::{sync::mpsc, thread, time::Duration};

    fn edit(value: u8) -> [u8; Decision::HEADER_BYTES + 1] {
        let mut encoded = [0; Decision::HEADER_BYTES + 1];
        encoded[Decision::HEADER_BYTES] = value;
        encoded
    }

    let directory = tempfile::tempdir()?;
    let paths = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&paths[0], store.clone(), 0)?,
            Shard::create_segmented(&paths[1], store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;

    let checkpoint_writer = store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (staged, ready) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let journal_ref = &journal;
        let slow = scope.spawn(move || {
            journal_ref.approve(
                7,
                &mut edit(0),
                |shard| {
                    let _append = shard.append(b"unpublished")?;
                    staged.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Err(Error::Conflict("abandon staged append".into()))
                },
                |_, _| Ok(()),
            )
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        let first = journal.approve(
            7,
            &mut edit(1),
            |shard| {
                assert!(matches!(
                    journal.approve(
                        7,
                        &mut edit(0),
                        |_| panic!("both approval lanes are occupied"),
                        |_, _| Ok(())
                    ),
                    Err(Error::ResourceExhausted(_))
                ));
                shard.append(b"first")
            },
            |_, _| Ok(()),
        );
        resume.send(()).unwrap();
        assert!(matches!(slow.join().unwrap(), Err(Error::Conflict(_))));
        let (lane, first) = first?;
        assert_eq!(lane, 1);
        assert_eq!(Decision::decode(&first)?.order, 1);
        Ok(())
    })?;
    checkpoint_writer.abort()?;
    drop((journal, store));

    let payload = paths[0].join("payload-0000000000000000");
    assert!(payload.metadata()?.len() > crate::PAGE_BYTES as u64);
    let store = reopen_pool(directory.path());
    let open_lanes = |store: &std::sync::Arc<crate::Store>| -> Result<[Shard; 2]> {
        Ok([
            Shard::open(&paths[0], store.clone(), 0)?,
            Shard::open(&paths[1], store.clone(), 1)?,
        ])
    };
    let mut first_orders = Vec::new();
    let journal = ApprovalJournal::recover(open_lanes(&store)?, |lane, _, decision| {
        first_orders.push((lane.lane(), decision.order));
        Ok(())
    })?;
    assert_eq!(first_orders, [(1, 1)]);
    assert_eq!(payload.metadata()?.len(), crate::PAGE_BYTES as u64);
    journal.approve(
        8,
        &mut edit(2),
        |shard| shard.append(b"second"),
        |_, _| Ok(()),
    )?;
    journal.approve(
        8,
        &mut edit(3),
        |shard| shard.append(b"third"),
        |_, _| Ok(()),
    )?;
    drop((journal, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    let journal = ApprovalJournal::recover(open_lanes(&store)?, |lane, record, decision| {
        recovered.push((
            lane.lane(),
            record.sequence(),
            decision.order,
            decision.epoch,
            decision.mutation[0],
        ));
        Ok(())
    })?;
    assert_eq!(
        recovered,
        [(1, 1, 1, 7, 1), (0, 1, 2, 8, 2), (0, 2, 3, 8, 3)]
    );
    let (_, fourth) = journal.approve(
        8,
        &mut edit(4),
        |shard| shard.append(b"fourth"),
        |_, _| Ok(()),
    )?;
    assert_eq!(Decision::decode(&fourth)?.order, 4);
    Ok(())
}

#[test]
fn checkpoint_excludes_a_blocked_projection_and_replays_its_lower_order() -> Result<()> {
    use crate::journal::{
        Shard,
        tests::{create_pool, reopen_pool},
    };
    use std::{sync::mpsc, thread, time::Duration};

    let directory = tempfile::tempdir()?;
    let paths = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&paths[0], store.clone(), 0)?,
            Shard::create_segmented(&paths[1], store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;

    thread::scope(|scope| -> Result<()> {
        let (started, projecting) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let journal = &journal;
        let slow = scope.spawn(move || {
            let mut first = [0; Decision::HEADER_BYTES + 1];
            first[Decision::HEADER_BYTES] = b'a';
            journal.approve(
                1,
                &mut first,
                |shard| shard.append(b"first"),
                |_, _| {
                    started.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                },
            )
        });
        projecting.recv_timeout(Duration::from_secs(3)).unwrap();
        let result = (|| -> Result<()> {
            let mut second = [0; Decision::HEADER_BYTES + 1];
            second[Decision::HEADER_BYTES] = b'b';
            let (lane, peer) = journal.approve(
                1,
                &mut second,
                |shard| shard.append(b"second"),
                |_, _| Ok(()),
            )?;
            assert_eq!(lane, 1);
            assert_eq!(Decision::decode(&peer)?.order, 2);

            let aborted = journal.checkpoint(
                1,
                |mut tx, _, _, decision| {
                    tx.put(b"visible-peer", decision.mutation)?;
                    Err(Error::Conflict("interrupt checkpoint".into()))
                },
                |_| unreachable!("failed checkpoint cannot retire"),
            );
            assert!(matches!(aborted, Err(Error::Conflict(_))));
            assert!(store.get(b"visible-peer")?.is_none());
            assert_eq!(
                journal
                    .checkpoint(
                        1,
                        |mut tx, lane, _, decision| {
                            assert_eq!((lane.lane(), decision.order), (1, 2));
                            tx.put(b"visible-peer", decision.mutation)?;
                            Ok(tx)
                        },
                        |_| Ok(())
                    )?
                    .count(),
                1
            );
            Ok(())
        })();
        resume.send(()).unwrap();
        slow.join().unwrap()?;
        result
    })?;
    drop((journal, store));

    let store = reopen_pool(directory.path());
    let lanes = [
        Shard::open(&paths[0], store.clone(), 0)?,
        Shard::open(&paths[1], store.clone(), 1)?,
    ];
    assert_eq!(
        store.get(b"visible-peer")?.as_deref(),
        Some(b"b".as_slice())
    );
    let mut replayed = Vec::new();
    let journal = ApprovalJournal::recover(lanes, |lane, _, decision| {
        replayed.push((lane.lane(), decision.order, decision.mutation[0]));
        Ok(())
    })?;
    assert_eq!(replayed, [(0, 1, b'a')]);
    let mut third = [0; Decision::HEADER_BYTES + 1];
    let (_, record) =
        journal.approve(1, &mut third, |shard| shard.append(b"third"), |_, _| Ok(()))?;
    assert_eq!(Decision::decode(&record)?.order, 3);
    Ok(())
}

#[test]
fn checkpoint_io_failure_recovers_both_lane_cursors_and_edits_together() -> Result<()> {
    use crate::device::{FaultAction, FaultInjection};
    use crate::journal::{
        Shard,
        tests::{create_pool, reopen_pool},
    };

    let key = |lane| [b'k', lane as u8];
    let run = |fault: Option<FaultInjection>| -> Result<usize> {
        let directory = tempfile::tempdir()?;
        let paths = [directory.path().join("a"), directory.path().join("b")];
        let store = create_pool(directory.path());
        let journal = ApprovalJournal::recover(
            [
                Shard::create_segmented(&paths[0], store.clone(), 0)?,
                Shard::create_segmented(&paths[1], store.clone(), 1)?,
            ],
            |_, _, _| unreachable!("new journal is empty"),
        )?;
        let mut first = [0; Decision::HEADER_BYTES + 1];
        journal.approve(
            1,
            &mut first,
            |shard| shard.append(b"a"),
            |_, _| {
                let mut second = [0; Decision::HEADER_BYTES + 1];
                journal.approve(1, &mut second, |shard| shard.append(b"b"), |_, _| Ok(()))?;
                Ok(())
            },
        )?;
        let mut tx = store.begin_write()?;
        tx.inject_fault(fault)?;
        tx.abort()?;
        let result = journal.checkpoint(
            2,
            |mut tx, lane, _, decision| {
                tx.put(&key(lane.lane()), &decision.order.to_be_bytes())?;
                Ok(tx)
            },
            |_| Ok(()),
        );
        let events = store.inner.group.lock().unwrap().io_events();
        if fault.is_none() {
            assert_eq!(result?.count(), 2);
        } else {
            assert!(result.is_err());
        }
        drop((journal, store));

        let store = reopen_pool(directory.path());
        let lanes = [
            Shard::open(&paths[0], store.clone(), 0)?,
            Shard::open(&paths[1], store.clone(), 1)?,
        ];
        let mut replayed = Vec::new();
        ApprovalJournal::recover(lanes, |lane, _, decision| {
            replayed.push((lane.lane(), decision.order));
            Ok(())
        })?;
        let snapshot = store.snapshot()?;
        let materialized = [snapshot.get(&key(0))?, snapshot.get(&key(1))?];
        match materialized {
            [None, None] => assert_eq!(replayed, [(0, 1), (1, 2)]),
            [Some(first), Some(second)] => {
                assert_eq!(&*first, &1u64.to_be_bytes());
                assert_eq!(&*second, &2u64.to_be_bytes());
                assert!(replayed.is_empty());
            }
            _ => panic!("the checkpoint published just one lane"),
        }
        Ok(events)
    };

    let events = run(None)?;
    assert!(events > 1);
    run(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))?;
    run(Some(FaultInjection {
        event: events,
        action: FaultAction::FailAfter,
    }))?;
    Ok(())
}

#[test]
fn full_proof_ring_leaves_the_other_lane_available() -> Result<()> {
    use crate::journal::{SLOTS, Shard, tests::create_pool};

    let directory = tempfile::tempdir()?;
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&directory.path().join("a"), store.clone(), 0)?,
            Shard::create_segmented(&directory.path().join("b"), store, 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let mut decision = [0; Decision::HEADER_BYTES + 1];
    for sequence in 1..=SLOTS {
        let (lane, record) =
            journal.approve(1, &mut decision, |shard| shard.append(b"a"), |_, _| Ok(()))?;
        assert_eq!((lane, record.sequence()), (0, sequence));
    }
    let (lane, record) =
        journal.approve(1, &mut decision, |shard| shard.append(b"b"), |_, _| Ok(()))?;
    assert_eq!((lane, record.sequence()), (1, 1));
    assert_eq!(
        journal
            .checkpoint_prepared(
                1,
                |through| {
                    assert_eq!(through, [SLOTS, 1]);
                    // Preflight can open participants that need the Store writer.
                    journal.store().begin_write()?.abort()
                },
                |_, tx, _, _, _| Ok((tx, true)),
                |_| {
                    let (lane, during_retirement) = journal.approve(
                        1,
                        &mut decision,
                        |shard| shard.append(b"other lane while the cut retires"),
                        |_, _| Ok(()),
                    )?;
                    assert_eq!((lane, during_retirement.sequence()), (1, 2));
                    Ok(())
                },
            )?
            .count(),
        1
    );
    let (lane, record) =
        journal.approve(1, &mut decision, |shard| shard.append(b"c"), |_, _| Ok(()))?;
    assert_eq!((lane, record.sequence()), (0, SLOTS + 1));
    Ok(())
}

#[test]
fn checkpoint_retains_a_canonical_payload_reference_across_reopen() -> Result<()> {
    use crate::{
        Address,
        journal::{
            Shard,
            tests::{create_pool, reopen_pool},
        },
    };

    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, store.clone(), 0)?,
            Shard::create_segmented(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let body = *b"first sector";
    let mut decision = [0; Decision::HEADER_BYTES + 1];
    journal.approve(1, &mut decision, |shard| shard.append(&body), |_, _| Ok(()))?;

    assert_eq!(
        journal
            .checkpoint(
                1,
                |mut tx, payload, _, _| {
                    let address = payload.segment_address(0, body.len())?;
                    tx.put(b"sector", &address.encode())?;
                    Ok(tx)
                },
                |_| Ok(())
            )?
            .count(),
        1
    );
    drop((journal, store));

    let store = reopen_pool(directory.path());
    let _journal = ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("checkpointed decisions must not replay"),
    )?;
    let address = Address::decode(&store.get(b"sector")?.expect("checkpointed reference"))?;
    let mut recovered = [0; 12];
    store.read_bytes(address, &mut recovered)?;
    assert_eq!(recovered, body);
    Ok(())
}
