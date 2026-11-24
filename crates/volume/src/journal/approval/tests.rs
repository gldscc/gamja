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

    fn approve_one(
        journal: &ApprovalJournal,
        epoch: u64,
        encoded: &mut [u8],
        body: &[u8],
        mut project: impl FnMut(Payload<'_>, &crate::journal::Record) -> Result<()>,
    ) -> Result<(usize, crate::journal::PublishedRecord)> {
        let frames = [body];
        let mut records = [BatchRecord {
            batch_index: 0,
            epoch,
            encoded,
            descriptor: &[],
            frames: &frames,
        }];
        let (lane, mut published) =
            journal.approve_batch(&mut records, |_, payload, record| project(payload, record))?;
        Ok((lane, published.pop().unwrap()))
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
        let slow = scope.spawn(move || -> Result<()> {
            let (_lane, _) = journal_ref.claim_lane()?;
            let _append = journal_ref.lanes[0].append(b"unpublished")?;
            staged.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(3)).unwrap();
            Err(Error::Conflict("abandon staged append".into()))
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        let first = {
            let mut buf = edit(1);
            approve_one(&journal, 7, &mut buf, b"first", |_, _| {
                assert!(matches!(
                    approve_one(&journal, 7, &mut edit(0), b"blocked", |_, _| Ok(())),
                    Err(Error::ResourceExhausted(_))
                ));
                Ok(())
            })
        };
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
    let mut second = edit(2);
    let mut third = edit(3);
    let f2 = [b"second".as_slice()];
    let f3 = [b"third".as_slice()];
    let mut batch = [
        BatchRecord {
            batch_index: 0,
            epoch: 8,
            encoded: &mut second,
            descriptor: &[],
            frames: &f2,
        },
        BatchRecord {
            batch_index: 1,
            epoch: 8,
            encoded: &mut third,
            descriptor: &[],
            frames: &f3,
        },
    ];
    journal.approve_batch(&mut batch, |_, _, _| Ok(()))?;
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
    let (_, fourth) = approve_one(&journal, 8, &mut edit(4), b"fourth", |_, _| Ok(()))?;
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
            let frames = [b"first".as_slice()];
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut first,
                descriptor: &[],
                frames: &frames,
            }];
            journal.approve_batch(&mut records, |_, _, _| {
                started.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(())
            })
        });
        projecting.recv_timeout(Duration::from_secs(3)).unwrap();
        let result = (|| -> Result<()> {
            let mut second = [0; Decision::HEADER_BYTES + 1];
            second[Decision::HEADER_BYTES] = b'b';
            let frames = [b"second".as_slice()];
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut second,
                descriptor: &[],
                frames: &frames,
            }];
            let (lane, published) = journal.approve_batch(&mut records, |_, _, _| Ok(()))?;
            assert_eq!(lane, 1);
            assert_eq!(Decision::decode(&published[0])?.order, 2);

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
    let frames = [b"third".as_slice()];
    let mut records = [BatchRecord {
        batch_index: 0,
        epoch: 1,
        encoded: &mut third,
        descriptor: &[],
        frames: &frames,
    }];
    let (_, published) = journal.approve_batch(&mut records, |_, _, _| Ok(()))?;
    assert_eq!(Decision::decode(&published[0])?.order, 3);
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
        let fa = [b"a".as_slice()];
        let mut first_rec = [BatchRecord {
            batch_index: 0,
            epoch: 1,
            encoded: &mut first,
            descriptor: &[],
            frames: &fa,
        }];
        journal.approve_batch(&mut first_rec, |_, _, _| {
            let mut second = [0; Decision::HEADER_BYTES + 1];
            let fb = [b"b".as_slice()];
            let mut second_rec = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut second,
                descriptor: &[],
                frames: &fb,
            }];
            journal.approve_batch(&mut second_rec, |_, _, _| Ok(()))?;
            Ok(())
        })?;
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
    let fa = [b"a".as_slice()];
    for sequence in 1..=SLOTS {
        let mut rec = [BatchRecord {
            batch_index: 0,
            epoch: 1,
            encoded: &mut decision,
            descriptor: &[],
            frames: &fa,
        }];
        let (lane, published) = journal.approve_batch(&mut rec, |_, _, _| Ok(()))?;
        assert_eq!((lane, published[0].sequence()), (0, sequence));
    }
    let fb = [b"b".as_slice()];
    let mut rec = [BatchRecord {
        batch_index: 0,
        epoch: 1,
        encoded: &mut decision,
        descriptor: &[],
        frames: &fb,
    }];
    let (lane, published) = journal.approve_batch(&mut rec, |_, _, _| Ok(()))?;
    assert_eq!((lane, published[0].sequence()), (1, 1));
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
                    let f = [b"other lane while the cut retires".as_slice()];
                    let mut rec = [BatchRecord {
                        batch_index: 0,
                        epoch: 1,
                        encoded: &mut decision,
                        descriptor: &[],
                        frames: &f,
                    }];
                    let (lane, published) = journal.approve_batch(&mut rec, |_, _, _| Ok(()))?;
                    assert_eq!((lane, published[0].sequence()), (1, 2));
                    Ok(())
                },
            )?
            .count(),
        1
    );
    let fc = [b"c".as_slice()];
    let mut rec = [BatchRecord {
        batch_index: 0,
        epoch: 1,
        encoded: &mut decision,
        descriptor: &[],
        frames: &fc,
    }];
    let (lane, published) = journal.approve_batch(&mut rec, |_, _, _| Ok(()))?;
    assert_eq!((lane, published[0].sequence()), (0, SLOTS + 1));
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
    let frames = [body.as_slice()];
    let mut rec = [BatchRecord {
        batch_index: 0,
        epoch: 1,
        encoded: &mut decision,
        descriptor: &[],
        frames: &frames,
    }];
    journal.approve_batch(&mut rec, |_, _, _| Ok(()))?;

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

#[test]
fn schedule_batch_picks_only_mutually_non_conflicting_ready_mutations() -> Result<()> {
    let mut schedule = Schedule::<_, u8, 12>::new(0)?;
    let v1 = Resource::Volume(1);
    let r0 = schedule.register([span(v1, 0, 4)])?;
    let r1 = schedule.register([span(v1, 2, 6)])?; // conflicts with r0
    let r2 = schedule.register([span(v1, 8, 12)])?; // disjoint
    let r3 = schedule.register([span(Resource::Volume(2), 0, 4)])?; // disjoint
    let barrier = schedule.register([span(Resource::Volume(3), 0, u64::MAX)])?; // disjoint barrier
    for (r, d) in [(r0, 0), (r1, 1), (r2, 2), (r3, 3)] {
        schedule.prepared(r, d)?;
    }
    schedule.prepare(barrier, 99, true)?;

    // First ready slot is r0 (mutation): batch grabs all non-conflicting mutations [r0, r2, r3],
    // excluding conflicting r1 AND excluding the barrier.
    let batch = schedule.take_mutation_batch(MAX_BATCH);
    let picked: Vec<_> = batch.into_iter().collect();
    assert_eq!(picked, vec![(r0, 0), (r2, 2), (r3, 3)]);
    // Barrier is still ready and picked cleanly by take_barrier.
    assert_eq!(schedule.next_is_barrier(), Some(true));
    assert_eq!(schedule.take_barrier(), Some((barrier, 99)));
    assert_eq!(schedule.next_is_barrier(), None);
    // Releasing r0 unlocks conflicting r1.
    schedule.finish(r0)?;
    assert_eq!(schedule.take_ready(), Some((r1, 1)));
    Ok(())
}

#[test]
fn replicated_gja2_hook_enforces_quorum_before_visible_and_preserves_origin_operation_id()
-> Result<()> {
    use crate::journal::{
        Shard,
        tests::{create_pool, reopen_pool},
    };
    fn edit(value: u8) -> [u8; Decision::HEADER_BYTES + 1] {
        let mut encoded = [0; Decision::HEADER_BYTES + 1];
        encoded[Decision::HEADER_BYTES] = value;
        encoded
    }

    let dir_primary = tempfile::tempdir()?;
    let primary_store = create_pool(dir_primary.path());
    let pa = dir_primary.path().join("lane-a");
    let pb = dir_primary.path().join("lane-b");
    let primary_journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&pa, primary_store.clone(), 0)?,
            Shard::create_segmented(&pb, primary_store.clone(), 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    let primary_exec = Executor::<[Access<Resource>; 1], u8, 4>::new(primary_journal)?;

    // Register a mutation, run commit_batch_replicated where `after_local_durable` SUCCEEDS,
    // and capture the GJA2 decision metadata & primary operation_id.
    let mut captured_origin = None;
    let mut primary_op_id = 0u128;
    let r1 = primary_exec.register([span(Resource::Volume(1), 0, 1)])?;
    primary_exec.prepared(r1, 1)?;
    primary_exec.dispatch_batch(std::time::Duration::from_millis(10), |work| {
        let Work::Mutations(items, publication) = work else {
            panic!("expected mutation work");
        };
        let (receipt, _) = items.into_iter().next().unwrap();
        let mut encoded = edit(b'x');
        let body = b"hello-gja2";
        let frames = [body.as_slice()];
        let mut rec = [BatchRecord {
            batch_index: 0,
            epoch: 7,
            encoded: &mut encoded,
            descriptor: &[],
            frames: &frames,
        }];
        let hook_ran_before_project = std::cell::Cell::new(false);
        let projected = std::cell::Cell::new(false);
        let res = publication.commit_batch_replicated(
            3,
            &mut rec,
            |_, published| {
                assert!(
                    !projected.get(),
                    "after_local_durable must run BEFORE project"
                );
                assert_eq!(primary_exec.visible_sequences(), [0, 0]);
                let d = Decision::decode(&published[0])?;
                assert_eq!(d.order, 1);
                assert_eq!(d.epoch, 7);
                assert_eq!(d.term, 3);
                assert_eq!(d.mutation, b"x");
                captured_origin = d.origin;
                hook_ran_before_project.set(true);
                Ok(())
            },
            |_, payload, record| {
                assert!(hook_ran_before_project.get());
                let d = Decision::decode(record)?;
                primary_op_id = payload.operation_id_for(&d, 2);
                assert_eq!(primary_op_id, payload.operation_id(2));
                projected.set(true);
                Ok(())
            },
        );
        assert!(res.is_ok());
        assert!(projected.get());
        BatchOutcomes::single((receipt, Ok(())))
    })?;
    assert_eq!(primary_exec.last_order(), 1);
    assert_eq!(primary_exec.last_term(), 3);
    assert_eq!(primary_exec.visible_sequences(), [1, 0]);

    // Apply the exact same replicated record to an independent follower (distinct incarnation/store!)
    // and verify `operation_id_for` produces the IDENTICAL u128 OperationId and persists across checkpoint/reopen.
    let (origin_incarnation, origin_sequence) = captured_origin.expect("GJA2 carries origin");
    let dir_follower = tempfile::tempdir()?;
    let follower_store = create_pool(dir_follower.path());
    let fa = dir_follower.path().join("lane-a");
    let fb = dir_follower.path().join("lane-b");
    let follower_journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&fa, follower_store.clone(), 0)?,
            Shard::create_segmented(&fb, follower_store.clone(), 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    let follower_exec = Executor::<[Access<Resource>; 1], u8, 4>::new(follower_journal)?;
    let mut follower_op_id = 0u128;
    follower_exec.apply_replicated_batch(
        &[ReplicatedRecord {
            order: 1,
            epoch: 7,
            term: 3,
            origin_incarnation,
            origin_sequence,
            mutation: b"x",
            payload: b"hello-gja2",
        }],
        |_, payload, _, decision| {
            follower_op_id = payload.operation_id_for(&decision, 2);
            assert_ne!(payload.operation_id(2), primary_op_id);
            Ok(())
        },
    )?;
    assert_eq!(follower_op_id, primary_op_id);
    assert_eq!(follower_exec.last_order(), 1);
    assert_eq!(follower_exec.last_term(), 3);
    assert_eq!(follower_exec.visible_sequences(), [1, 0]);

    // Checkpoint follower, drop, reopen -> last_order and last_term persist cleanly!
    follower_exec.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    drop((follower_exec, follower_store));
    let reopened_store = reopen_pool(dir_follower.path());
    let reopened = ApprovalJournal::recover(
        [
            Shard::open(&fa, reopened_store.clone(), 0)?,
            Shard::open(&fb, reopened_store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("checkpointed record must not replay"),
    )?;
    assert_eq!(reopened.last_order(), 1);
    assert_eq!(reopened.last_term(), 3);

    // Now test `after_local_durable` FAILURE on primary: must fence journal, NOT call project,
    // NOT advance visible_sequences, and return OutcomeUnknown!
    let r2 = primary_exec.register([span(Resource::Volume(2), 0, 1)])?;
    primary_exec.prepared(r2, 2)?;
    let visible_before = primary_exec.visible_sequences();
    let mut project_called = false;
    let outcomes = primary_exec
        .dispatch_batch(std::time::Duration::from_millis(10), |work| {
            let Work::Mutations(items, publication) = work else {
                panic!("expected mutation work");
            };
            let (receipt, _) = items.into_iter().next().unwrap();
            let mut encoded = edit(b'y');
            let body = b"fail-quorum";
            let frames = [body.as_slice()];
            let mut rec = [BatchRecord {
                batch_index: 0,
                epoch: 8,
                encoded: &mut encoded,
                descriptor: &[],
                frames: &frames,
            }];
            let res = publication.commit_batch_replicated(
                3,
                &mut rec,
                |_, _| Err(Error::OutcomeUnknown("quorum lost".into())),
                |_, _, _| {
                    project_called = true;
                    Ok(())
                },
            );
            BatchOutcomes::single((receipt, res.map(|_| ())))
        })?
        .expect("dispatched batch");
    assert!(!project_called, "project MUST NOT run when quorum fails");
    assert!(matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_))));
    assert_eq!(
        primary_exec.visible_sequences(),
        visible_before,
        "visible frontier MUST NOT advance when quorum fails"
    );
    assert!(primary_exec.require_healthy().is_err());
    Ok(())
}
