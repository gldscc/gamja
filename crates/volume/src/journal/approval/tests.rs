use super::*;
use crate::{
    Address,
    device::{FaultAction, FaultInjection},
    journal::{
        SLOTS, Shard,
        tests::{create_pool, reopen_pool},
    },
};
use std::{sync::mpsc, thread, time::Duration};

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

#[test]
fn schedule_ordering_cancellation_fairness_ownership_and_batch_picking() -> Result<()> {
    // 1. Flush waits for earlier preparing write while disjoint work proceeds.
    {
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
        schedule.prepared(earlier, ())?;
        assert_eq!(schedule.take_ready(), Some((earlier, ())));
        schedule.finish(earlier)?;
        assert_eq!(schedule.take_ready(), Some((flush, ())));
        schedule.finish(flush)?;
        assert_eq!(schedule.take_ready(), Some((later, ())));
    }

    // 2. Full keys vs byte ranges, cancellation edge cleanup, high-slot fairness, and receipt ownership.
    {
        let mut schedule = Schedule::<_, (), 5>::new(20)?;
        let file = Resource::File(1, 9);
        let _pending = schedule.register([span(file, 0, 8)])?;
        let key = Resource::Object(9, 42, "key");
        let put = schedule.register([span(key, 0, 1)])?;
        let overwrite = schedule.register([span(key, 0, 1)])?;
        let colliding = schedule.register([span(Resource::Object(9, 42, "other"), 0, 1)])?;
        let disjoint = schedule.register([span(file, 8, 16)])?;
        for r in [put, overwrite, colliding, disjoint] {
            schedule.prepared(r, ())?;
        }
        assert_eq!(schedule.take_ready(), Some((put, ())));
        assert_eq!(schedule.take_ready(), Some((colliding, ())));
        assert_eq!(schedule.take_ready(), Some((disjoint, ())));
        assert!(schedule.cancel(put).is_err());
        schedule.finish(put)?;
        assert_eq!(schedule.take_ready(), Some((overwrite, ())));

        let mut cancel_sched = Schedule::<_, (), 3>::new(0)?;
        let v = Resource::Volume(1);
        let first = cancel_sched.register([span(v, 0, 8)])?;
        let crosses = cancel_sched.register([span(v, 0, 16)])?;
        let last = cancel_sched.register([span(v, 8, 16)])?;
        cancel_sched.prepared(first, ())?;
        cancel_sched.prepared(last, ())?;
        assert_eq!(cancel_sched.take_ready(), Some((first, ())));
        cancel_sched.cancel(crosses)?;
        let reused = cancel_sched.register([span(v, 8, 16)])?;
        assert!(cancel_sched.prepared(crosses, ()).is_err());
        cancel_sched.prepared(reused, ())?;
        assert_eq!(cancel_sched.take_ready(), Some((last, ())));
        cancel_sched.finish(first)?;
        cancel_sched.finish(last)?;
        assert_eq!(cancel_sched.take_ready(), Some((reused, ())));

        let mut fair = Schedule::<_, (), 2>::new(0)?;
        let low = Resource::Volume(1);
        let s1 = fair.register([span(low, 0, 1)])?;
        let s2 = fair.register([span(Resource::Volume(2), 0, 1)])?;
        fair.prepared(s1, ())?;
        fair.prepared(s2, ())?;
        assert_eq!(fair.take_ready(), Some((s1, ())));
        fair.finish(s1)?;
        let recycled = fair.register([span(low, 0, 1)])?;
        fair.prepared(recycled, ())?;
        assert_eq!(fair.take_ready(), Some((s2, ())));
        assert_eq!(fair.take_ready(), Some((recycled, ())));

        let mut a = Schedule::<_, &str, 1>::new(0)?;
        let mut b = Schedule::<_, _, 1>::new(0)?;
        let ra = a.register([span(Resource::Volume(1), 0, 1)])?;
        let rb = b.register([span(Resource::Volume(2), 0, 1)])?;
        assert!(b.prepared(ra, "wrong").is_err());
        b.prepared(rb, "ok")?;
        assert_eq!(b.take_ready(), Some((rb, "ok")));
        assert!(b.finish(ra).is_err());
        b.finish(rb)?;
    }

    // 3. Batch picking grabs only mutually non-conflicting non-barrier mutations.
    let mut schedule = Schedule::<_, u8, 12>::new(0)?;
    let v1 = Resource::Volume(1);
    let r0 = schedule.register([span(v1, 0, 4)])?;
    let r1 = schedule.register([span(v1, 2, 6)])?;
    let r2 = schedule.register([span(v1, 8, 12)])?;
    let r3 = schedule.register([span(Resource::Volume(2), 0, 4)])?;
    let barrier = schedule.register([span(Resource::Volume(3), 0, u64::MAX)])?;
    for (r, d) in [(r0, 0), (r1, 1), (r2, 2), (r3, 3)] {
        schedule.prepared(r, d)?;
    }
    schedule.prepare(barrier, 99, true)?;
    let picked: Vec<_> = schedule
        .take_mutation_batch(MAX_BATCH)
        .into_iter()
        .collect();
    assert_eq!(picked, vec![(r0, 0), (r2, 2), (r3, 3)]);
    assert_eq!(schedule.next_is_barrier(), Some(true));
    assert_eq!(schedule.take_barrier(), Some((barrier, 99)));
    schedule.finish(r0)?;
    assert_eq!(schedule.take_ready(), Some((r1, 1)));
    Ok(())
}

#[test]
fn approval_journal_recovery_checkpoint_faults_and_lane_availability() -> Result<()> {
    // 1. Reopen merges both lanes in order, discards unpublished staged body, and retains checkpointed payload refs.
    {
        let dir = tempfile::tempdir()?;
        let paths = [dir.path().join("a"), dir.path().join("b")];
        let store = create_pool(dir.path());
        let journal = ApprovalJournal::recover(
            [
                Shard::create_segmented(&paths[0], store.clone(), 0)?,
                Shard::create_segmented(&paths[1], store.clone(), 1)?,
            ],
            |_, _, _| unreachable!(),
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
            let (lane, first) = approve_one(&journal, 7, &mut edit(1), b"first", |_, _| {
                assert!(matches!(
                    approve_one(&journal, 7, &mut edit(0), b"blocked", |_, _| Ok(())),
                    Err(Error::ResourceExhausted(_))
                ));
                Ok(())
            })?;
            resume.send(()).unwrap();
            assert!(matches!(slow.join().unwrap(), Err(Error::Conflict(_))));
            assert_eq!((lane, Decision::decode(&first)?.order), (1, 1));
            Ok(())
        })?;
        checkpoint_writer.abort()?;
        drop((journal, store));

        let payload = paths[0].join("payload-0000000000000000");
        assert!(payload.metadata()?.len() > crate::PAGE_BYTES as u64);
        let store = reopen_pool(dir.path());
        let mut first_orders = Vec::new();
        let journal = ApprovalJournal::recover(
            [
                Shard::open(&paths[0], store.clone(), 0)?,
                Shard::open(&paths[1], store.clone(), 1)?,
            ],
            |lane, _, decision| {
                first_orders.push((lane.lane(), decision.order));
                Ok(())
            },
        )?;
        assert_eq!(first_orders, [(1, 1)]);
        assert_eq!(payload.metadata()?.len(), crate::PAGE_BYTES as u64);
        // Checkpoint record 1 with a canonical segment payload reference and reopen cleanly.
        assert_eq!(
            journal
                .checkpoint(
                    1,
                    |mut tx, payload, _, _| {
                        let address = payload.segment_address(0, 5)?;
                        tx.put(b"sector", &address.encode())?;
                        Ok(tx)
                    },
                    |_| Ok(()),
                )?
                .count(),
            1
        );
        approve_one(&journal, 8, &mut edit(2), b"second", |_, _| Ok(()))?;
        drop((journal, store));

        let store = reopen_pool(dir.path());
        let mut recovered = Vec::new();
        let journal = ApprovalJournal::recover(
            [
                Shard::open(&paths[0], store.clone(), 0)?,
                Shard::open(&paths[1], store.clone(), 1)?,
            ],
            |lane, record, decision| {
                recovered.push((
                    lane.lane(),
                    record.sequence(),
                    decision.order,
                    decision.epoch,
                ));
                Ok(())
            },
        )?;
        assert_eq!(recovered, [(0, 1, 2, 8)]);
        let address = Address::decode(&store.get(b"sector")?.unwrap())?;
        let mut out = [0; 5];
        store.read_bytes(address, &mut out)?;
        assert_eq!(&out, b"first");
        let (_, third) = approve_one(&journal, 8, &mut edit(3), b"third", |_, _| Ok(()))?;
        assert_eq!(Decision::decode(&third)?.order, 3);
    }

    // 2. Checkpoint excludes a blocked projection and replays its lower order on reopen.
    {
        let dir = tempfile::tempdir()?;
        let paths = [dir.path().join("a"), dir.path().join("b")];
        let store = create_pool(dir.path());
        let journal = ApprovalJournal::recover(
            [
                Shard::create_segmented(&paths[0], store.clone(), 0)?,
                Shard::create_segmented(&paths[1], store.clone(), 1)?,
            ],
            |_, _, _| unreachable!(),
        )?;
        thread::scope(|scope| -> Result<()> {
            let (started, projecting) = mpsc::channel();
            let (resume, released) = mpsc::channel();
            let journal = &journal;
            let slow = scope.spawn(move || {
                approve_one(journal, 1, &mut edit(b'a'), b"first", |_, _| {
                    started.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            });
            projecting.recv_timeout(Duration::from_secs(3)).unwrap();
            let result = (|| -> Result<()> {
                let (lane, second) =
                    approve_one(journal, 1, &mut edit(b'b'), b"second", |_, _| Ok(()))?;
                assert_eq!((lane, Decision::decode(&second)?.order), (1, 2));
                assert!(matches!(
                    journal.checkpoint(
                        1,
                        |mut tx, _, _, d| {
                            tx.put(b"visible-peer", d.mutation)?;
                            Err(Error::Conflict("interrupt".into()))
                        },
                        |_| unreachable!(),
                    ),
                    Err(Error::Conflict(_))
                ));
                assert!(store.get(b"visible-peer")?.is_none());
                assert_eq!(
                    journal
                        .checkpoint(
                            1,
                            |mut tx, lane, _, d| {
                                assert_eq!((lane.lane(), d.order), (1, 2));
                                tx.put(b"visible-peer", d.mutation)?;
                                Ok(tx)
                            },
                            |_| Ok(()),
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

        let store = reopen_pool(dir.path());
        assert_eq!(
            store.get(b"visible-peer")?.as_deref(),
            Some(b"b".as_slice())
        );
        let mut replayed = Vec::new();
        ApprovalJournal::recover(
            [
                Shard::open(&paths[0], store.clone(), 0)?,
                Shard::open(&paths[1], store, 1)?,
            ],
            |lane, _, d| {
                replayed.push((lane.lane(), d.order, d.mutation[0]));
                Ok(())
            },
        )?;
        assert_eq!(replayed, [(0, 1, b'a')]);
    }

    // 3. Checkpoint I/O failure recovers both lane cursors and edits atomically.
    {
        let key = |lane| [b'k', lane as u8];
        let run = |fault: Option<FaultInjection>| -> Result<usize> {
            let dir = tempfile::tempdir()?;
            let paths = [dir.path().join("a"), dir.path().join("b")];
            let store = create_pool(dir.path());
            let journal = ApprovalJournal::recover(
                [
                    Shard::create_segmented(&paths[0], store.clone(), 0)?,
                    Shard::create_segmented(&paths[1], store.clone(), 1)?,
                ],
                |_, _, _| unreachable!(),
            )?;
            approve_one(&journal, 1, &mut edit(1), b"a", |_, _| {
                approve_one(&journal, 1, &mut edit(2), b"b", |_, _| Ok(()))?;
                Ok(())
            })?;
            let mut tx = store.begin_write()?;
            tx.inject_fault(fault)?;
            tx.abort()?;
            let result = journal.checkpoint(
                2,
                |mut tx, lane, _, d| {
                    tx.put(&key(lane.lane()), &d.order.to_be_bytes())?;
                    Ok(tx)
                },
                |_| Ok(()),
            );
            let events = store.inner.group.lock().unwrap().io_events();
            assert_eq!(result.is_err(), fault.is_some());
            drop((journal, store));

            let store = reopen_pool(dir.path());
            let mut replayed = Vec::new();
            ApprovalJournal::recover(
                [
                    Shard::open(&paths[0], store.clone(), 0)?,
                    Shard::open(&paths[1], store.clone(), 1)?,
                ],
                |lane, _, d| {
                    replayed.push((lane.lane(), d.order));
                    Ok(())
                },
            )?;
            let snap = store.snapshot()?;
            match [snap.get(&key(0))?, snap.get(&key(1))?] {
                [None, None] => assert_eq!(replayed, [(0, 1), (1, 2)]),
                [Some(a), Some(b)] => {
                    assert_eq!(
                        (&*a, &*b),
                        (&1u64.to_be_bytes()[..], &2u64.to_be_bytes()[..])
                    );
                    assert!(replayed.is_empty());
                }
                _ => panic!("checkpoint published only one lane"),
            }
            Ok(events)
        };
        let events = run(None)?;
        run(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        run(Some(FaultInjection {
            event: events,
            action: FaultAction::FailAfter,
        }))?;
    }

    // 4. Full proof ring on lane 0 leaves lane 1 available and retires cleanly via checkpoint_prepared.
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&dir.path().join("a"), store.clone(), 0)?,
            Shard::create_segmented(&dir.path().join("b"), store, 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    let mut decision = edit(0);
    for seq in 1..=SLOTS {
        let (lane, rec) = approve_one(&journal, 1, &mut decision, b"a", |_, _| Ok(()))?;
        assert_eq!((lane, rec.sequence()), (0, seq));
    }
    let (lane, rec) = approve_one(&journal, 1, &mut decision, b"b", |_, _| Ok(()))?;
    assert_eq!((lane, rec.sequence()), (1, 1));
    assert_eq!(
        journal
            .checkpoint_prepared(
                1,
                |through| {
                    assert_eq!(through, [SLOTS, 1]);
                    journal.store().begin_write()?.abort()
                },
                |_, tx, _, _, _| Ok((tx, true)),
                |_| {
                    let (lane, rec) =
                        approve_one(&journal, 1, &mut decision, b"peer", |_, _| Ok(()))?;
                    assert_eq!((lane, rec.sequence()), (1, 2));
                    Ok(())
                },
            )?
            .count(),
        1
    );
    let (lane, rec) = approve_one(&journal, 1, &mut decision, b"c", |_, _| Ok(()))?;
    assert_eq!((lane, rec.sequence()), (0, SLOTS + 1));
    Ok(())
}

#[test]
fn replicated_gja2_hook_enforces_quorum_before_visible_and_preserves_origin_operation_id()
-> Result<()> {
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

    let mut captured_origin = None;
    let mut primary_op_id = 0u128;
    let r1 = primary_exec.register([span(Resource::Volume(1), 0, 1)])?;
    primary_exec.prepared(r1, 1)?;
    primary_exec.dispatch_batch(Duration::from_millis(10), |work| {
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
                assert!(!projected.get());
                assert_eq!(primary_exec.visible_sequences(), [0, 0]);
                let d = Decision::decode(&published[0])?;
                assert_eq!(
                    (d.order, d.epoch, d.term, d.mutation),
                    (1, 7, 3, b"x".as_slice())
                );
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
        assert!(res.is_ok() && projected.get());
        BatchOutcomes::single((receipt, Ok(())))
    })?;
    assert_eq!(
        (primary_exec.last_order(), primary_exec.last_term()),
        (1, 3)
    );
    assert_eq!(primary_exec.visible_sequences(), [1, 0]);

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
    assert_eq!(follower_exec.visible_sequences(), [1, 0]);

    follower_exec.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    drop((follower_exec, follower_store));
    let reopened_store = reopen_pool(dir_follower.path());
    let reopened = ApprovalJournal::recover(
        [
            Shard::open(&fa, reopened_store.clone(), 0)?,
            Shard::open(&fb, reopened_store, 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    assert_eq!((reopened.last_order(), reopened.last_term()), (1, 3));

    // Failing `after_local_durable` fences journal, skips project, and leaves visible frontier unchanged.
    let r2 = primary_exec.register([span(Resource::Volume(2), 0, 1)])?;
    primary_exec.prepared(r2, 2)?;
    let visible_before = primary_exec.visible_sequences();
    let mut project_called = false;
    let outcomes = primary_exec
        .dispatch_batch(Duration::from_millis(10), |work| {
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
    assert!(!project_called);
    assert!(matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_))));
    assert_eq!(primary_exec.visible_sequences(), visible_before);
    assert!(primary_exec.require_healthy().is_err());
    Ok(())
}
