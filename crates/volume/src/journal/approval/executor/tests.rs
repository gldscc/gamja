#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::journal::{
    Shard,
    approval::Decision,
    tests::{create_pool, reopen_pool},
};
use std::{sync::mpsc, thread};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u64),
    File(u64, u64),
    Object(u64, &'static str),
}

fn range(resource: Resource, start: u64, end: u64) -> [Access<Resource>; 1] {
    [Access {
        resource,
        start,
        end,
        write: true,
    }]
}

fn approve_batch_bytes(
    work: Work<'_, u8>,
    mut validate: impl FnMut(u8) -> Result<u64>,
    mut project: impl FnMut(u8) -> Result<()>,
) -> BatchOutcomes<u64> {
    let Work::Mutations(items, publication) = work else {
        panic!("expected mutations");
    };
    let count = items.len();
    let mut receipts = [None; MAX_BATCH];
    let mut bytes = [0u8; MAX_BATCH];
    let mut outcomes: [Option<Result<u64>>; MAX_BATCH] = std::array::from_fn(|_| None);
    let mut encoded = [[0u8; Decision::HEADER_BYTES + 1]; MAX_BATCH];
    let mut payload_bytes = [[0u8; 1]; MAX_BATCH];
    let mut epochs = [0u64; MAX_BATCH];
    let mut survivors = [0usize; MAX_BATCH];
    let mut survivor_count = 0usize;

    for (idx, (receipt, byte)) in items.into_iter().enumerate() {
        receipts[idx] = Some(receipt);
        bytes[idx] = byte;
        match validate(byte) {
            Ok(epoch) => {
                encoded[survivor_count][Decision::HEADER_BYTES] = byte;
                payload_bytes[survivor_count][0] = byte;
                epochs[survivor_count] = epoch;
                survivors[survivor_count] = idx;
                survivor_count += 1;
            }
            Err(error) => {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    publication.fence();
                }
                outcomes[idx] = Some(Err(error));
            }
        }
    }

    if survivor_count != 0 && publication.healthy().is_ok() {
        let mut frame_refs: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut records = Vec::with_capacity(survivor_count);
        for ((s_idx, enc), (pay, fref)) in encoded[..survivor_count].iter_mut().enumerate().zip(
            payload_bytes[..survivor_count]
                .iter()
                .zip(frame_refs[..survivor_count].iter_mut()),
        ) {
            fref[0] = pay.as_slice();
            records.push(BatchRecord {
                batch_index: survivors[s_idx],
                epoch: epochs[s_idx],
                encoded: enc,
                descriptor: &[],
                frames: &fref[..],
            });
        }
        let commit =
            publication.commit_batch(&mut records, |s_idx, _, _| project(bytes[survivors[s_idx]]));
        drop(records);
        match commit {
            Ok((_, published)) => {
                for (s_idx, record) in published.iter().enumerate() {
                    let batch_idx = survivors[s_idx];
                    outcomes[batch_idx] = Some(Decision::decode(record).map(|d| d.order));
                }
            }
            Err(error) => {
                for &batch_idx in &survivors[..survivor_count] {
                    outcomes[batch_idx] = Some(Err(match &error {
                        Error::OutcomeUnknown(msg) => Error::OutcomeUnknown(msg.clone()),
                        Error::Conflict(msg) => Error::Conflict(msg.clone()),
                        other => Error::OutcomeUnknown(other.to_string()),
                    }));
                }
            }
        }
    }

    let mut out = BatchOutcomes::new();
    for idx in 0..count {
        out.push((
            receipts[idx].unwrap(),
            outcomes[idx]
                .take()
                .unwrap_or_else(|| Err(Error::OutcomeUnknown("missing batch outcome".into()))),
        ));
    }
    out
}

fn approve(work: Work<'_, u8>, mut project: impl FnMut() -> Result<()>) -> BatchOutcomes<u64> {
    approve_batch_bytes(work, |_| Ok(23), |_| project())
}

fn single_outcome<T>(batch: Option<BatchOutcomes<T>>) -> Option<(Receipt, Result<T>)> {
    let batch = batch?;
    assert_eq!(batch.len(), 1);
    batch.into_iter().next()
}

type TestExecutor = Executor<[Access<Resource>; 1], u8, 8>;

fn open_executor(
    dir: &std::path::Path,
) -> Result<(
    std::sync::Arc<crate::Store>,
    [std::path::PathBuf; 2],
    TestExecutor,
)> {
    let paths = [dir.join("a"), dir.join("b")];
    let store = create_pool(dir);
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&paths[0], store.clone(), 0)?,
            Shard::create_segmented(&paths[1], store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    Ok((store, paths, Executor::new(journal)?))
}

#[test]
fn batch_dispatch_rejects_stale_item_without_failing_survivors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let (store, [a, b], executor) = open_executor(directory.path())?;
    let r1 = executor.register(range(Resource::Volume(1), 0, 1))?;
    let r2 = executor.register(range(Resource::Volume(2), 0, 1))?;
    let r3 = executor.register(range(Resource::Volume(3), 0, 1))?;
    let r4 = executor.register(range(Resource::Volume(4), 0, 1))?;
    executor.prepared(r1, b'1')?;
    executor.prepared(r2, b'2')?;
    executor.prepared(r3, b'3')?;
    executor.prepared(r4, b'4')?;

    let outcomes = executor
        .dispatch_batch(Duration::ZERO, |work| {
            approve_batch_bytes(
                work,
                |byte| {
                    if byte == b'2' {
                        Err(Error::Conflict("stale epoch on item 2".into()))
                    } else {
                        Ok(42)
                    }
                },
                |_| Ok(()),
            )
        })?
        .expect("4-item batch dispatched");
    assert_eq!(outcomes.len(), 4);
    assert_eq!((outcomes[0].0, *outcomes[0].1.as_ref().unwrap()), (r1, 1));
    assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
    assert_eq!((outcomes[2].0, *outcomes[2].1.as_ref().unwrap()), (r3, 2));
    assert_eq!((outcomes[3].0, *outcomes[3].1.as_ref().unwrap()), (r4, 3));
    assert_eq!(executor.pending_status()?.lanes, [3, 0]);
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |payload, record, decision| {
            let mut body = [0; 1];
            payload.read(&mut body)?;
            assert_eq!(&body, decision.mutation);
            recovered.push((
                record.sequence(),
                record.batch_start(),
                record.batch_len(),
                decision.order,
                decision.epoch,
                decision.mutation[0],
            ));
            Ok(())
        },
    )?;
    assert_eq!(
        recovered,
        [
            (1, 1, 3, 1, 42, b'1'),
            (2, 1, 3, 2, 42, b'3'),
            (3, 1, 3, 3, 42, b'4'),
        ]
    );
    Ok(())
}

#[test]
fn executor_lanes_barriers_pending_status_and_fencing_invariants() -> Result<()> {
    // 1. Saturated lanes queue work, flush waits for projection, and pending_status tracks occupancy across checkpoints.
    {
        let dir = tempfile::tempdir()?;
        let (store, [a, b], executor) = open_executor(dir.path())?;
        assert!(executor.pending_status()?.is_empty());
        let write = executor.register(range(Resource::Volume(7), 0, 1))?;
        let flush = executor.register(range(Resource::Volume(7), 0, u64::MAX))?;
        let later = executor.register(range(Resource::Volume(7), 1, 2))?;
        executor.barrier(flush, 0)?;
        executor.prepared(later, b'd')?;
        assert!(
            executor
                .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() })?
                .is_none()
        );

        executor.prepared(write, b'a')?;
        let checkpoint_writer = store.begin_write()?;
        thread::scope(|scope| -> Result<()> {
            let (first_started, first_projecting) = mpsc::channel();
            let (first_resume, first_release) = mpsc::channel();
            let executor = &executor;
            let first = scope.spawn(move || {
                executor.dispatch_batch(Duration::ZERO, |work| {
                    approve(work, || {
                        first_started.send(()).unwrap();
                        first_release.recv_timeout(Duration::from_secs(3)).unwrap();
                        Ok(())
                    })
                })
            });
            first_projecting
                .recv_timeout(Duration::from_secs(3))
                .unwrap();

            let peer = executor.register(range(Resource::File(4, 11), 0, 4096))?;
            executor.prepared(peer, b'b')?;
            let (peer_pub, peer_settling) = mpsc::channel();
            let (peer_resume, peer_release) = mpsc::channel();
            let second = scope.spawn(move || {
                executor.dispatch_batch(Duration::ZERO, |work| {
                    let outcomes = approve(work, || Ok(()));
                    peer_pub.send(()).unwrap();
                    peer_release.recv_timeout(Duration::from_secs(3)).unwrap();
                    outcomes
                })
            });
            peer_settling.recv_timeout(Duration::from_secs(3)).unwrap();

            let object = executor.register(range(Resource::Object(5, "key"), 0, 1))?;
            executor.prepared(object, b'c')?;
            let other_flush = executor.register(range(Resource::Volume(8), 0, u64::MAX))?;
            executor.barrier(other_flush, 0)?;
            let (r, res) = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
                let Work::Barrier(r, 0) = work else {
                    panic!("expected barrier");
                };
                BatchOutcomes::single((r, Ok(())))
            })?)
            .unwrap();
            assert_eq!(r, other_flush);
            res?;
            assert!(
                executor
                    .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() })?
                    .is_none()
            );

            peer_resume.send(()).unwrap();
            assert_eq!(single_outcome(second.join().unwrap()?).unwrap().1?, 2);
            let (r, res) = single_outcome(
                executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
            )
            .unwrap();
            assert_eq!((r, res?), (object, 3));

            first_resume.send(()).unwrap();
            assert_eq!(single_outcome(first.join().unwrap()?).unwrap().1?, 1);
            let (r, res) =
                single_outcome(executor.dispatch_batch(Duration::from_secs(1), |work| {
                    let Work::Barrier(r, 0) = work else {
                        panic!("expected barrier");
                    };
                    BatchOutcomes::single((r, Ok(())))
                })?)
                .unwrap();
            assert_eq!(r, flush);
            res?;
            let (r, res) = single_outcome(
                executor.dispatch_batch(Duration::ZERO, |work| approve(work, || Ok(())))?,
            )
            .unwrap();
            assert_eq!((r, res?), (later, 4));
            Ok(())
        })?;
        checkpoint_writer.abort()?;

        let status = executor.pending_status()?;
        assert_eq!(status.total, 4);
        assert_eq!(status.lanes[0] + status.lanes[1], 4);
        assert_eq!(
            executor
                .checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?
                .count(),
            1
        );
        assert_eq!(executor.pending_status()?.total, 3);
        drop((executor, store));

        let store = reopen_pool(dir.path());
        let mut recovered = Vec::new();
        ApprovalJournal::recover(
            [
                Shard::open(&a, store.clone(), 0)?,
                Shard::open(&b, store, 1)?,
            ],
            |_, _, d| {
                recovered.push((d.order, d.mutation[0]));
                Ok(())
            },
        )?;
        assert_eq!(recovered, [(2, b'b'), (3, b'c'), (4, b'd')]);
    }

    // 2. enter_barrier orders conflicts, allows disjoint concurrency, and rejects closed admission.
    {
        let dir = tempfile::tempdir()?;
        let (_store, _paths, executor) = open_executor(dir.path())?;
        assert!(matches!(
            executor.enter_barrier(range(Resource::Object(5, "bad"), 1, 1)),
            Err(Error::InvalidArgument(_))
        ));
        let key = Resource::Object(5, "target");
        let disjoint = Resource::Object(5, "disjoint");
        let pred = executor.register(range(key, 0, 1))?;
        thread::scope(|scope| -> Result<()> {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let exec_ref = &executor;
            let barrier_t = scope.spawn(move || -> Result<()> {
                let guard = exec_ref.enter_barrier(range(key, 0, 1))?;
                entered_tx.send(guard.receipt()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                drop(guard);
                Ok(())
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            while executor.lock()?.active.count_ones() != 2 {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            let succ = executor.register(range(key, 0, 1))?;
            executor.prepared(succ, b's')?;
            assert!(entered_rx.try_recv().is_err());

            let indep_guard = executor.enter_barrier(range(disjoint, 0, 1))?;
            let indep_mut = executor.register(range(Resource::Object(5, "other"), 0, 1))?;
            executor.prepared(indep_mut, b'o')?;
            assert_eq!(
                single_outcome(
                    executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?,
                )
                .unwrap()
                .0,
                indep_mut
            );
            drop(indep_guard);

            executor.prepared(pred, b'p')?;
            assert_eq!(
                single_outcome(
                    executor.dispatch_batch(Duration::ZERO, |w| approve(w, || Ok(())))?,
                )
                .unwrap()
                .0,
                pred
            );
            let barrier_r = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(
                barrier_r.sequence() > pred.sequence() && barrier_r.sequence() < succ.sequence()
            );
            assert!(
                executor
                    .dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() })?
                    .is_none()
            );
            release_tx.send(()).unwrap();
            barrier_t.join().unwrap()?;
            assert_eq!(
                single_outcome(
                    executor.dispatch_batch(Duration::from_secs(1), |w| approve(w, || Ok(())))?,
                )
                .unwrap()
                .0,
                succ
            );
            Ok(())
        })?;
        executor.close_admission()?;
        assert!(matches!(
            executor.enter_barrier(range(key, 0, 1)),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(executor.is_closed_and_idle()?);
    }

    // 3. Proof write failure fences journal, preserves Phase-1 errors, and drains undispatched work.
    {
        let dir = tempfile::tempdir()?;
        let (_store, _paths, executor) = open_executor(dir.path())?;
        let r1 = executor.register(range(Resource::Volume(1), 0, 1))?;
        let r2 = executor.register(range(Resource::Volume(2), 0, 1))?;
        let r3 = executor.register(range(Resource::Volume(3), 0, 1))?;
        let succ = executor.register(range(Resource::Volume(1), 0, 1))?;
        executor.prepared(r1, b'a')?;
        executor.prepared(r2, b'b')?;
        executor.prepared(r3, b'c')?;
        executor.prepared(succ, b's')?;
        executor.inject_proof_write_failure(0);
        let outcomes = executor
            .dispatch_batch(Duration::ZERO, |work| {
                approve_batch_bytes(
                    work,
                    |b| {
                        if b == b'b' {
                            Err(Error::Conflict("stale".into()))
                        } else {
                            Ok(9)
                        }
                    },
                    |_| unreachable!(),
                )
            })?
            .unwrap();
        assert!(matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
        assert!(matches!(outcomes[2].1, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(
            executor.dispatch_batch(Duration::ZERO, |_| -> BatchOutcomes<()> { unreachable!() }),
            Err(Error::OutcomeUnknown(_))
        ));
        let mut rejected = Vec::new();
        executor.reject_undispatched(|b| rejected.push(b));
        assert_eq!(rejected, [b's']);
        assert!(executor.is_closed_and_idle()?);
    }

    // 4. Uncertain projection fences successors, wakes waiting enter_barrier, and replays durable record on reopen.
    let dir = tempfile::tempdir()?;
    let (store, [a, b], executor) = open_executor(dir.path())?;
    let resource = Resource::Volume(9);
    let uncertain = executor.register(range(resource, 0, 1))?;
    executor.prepared(uncertain, b'u')?;
    thread::scope(|scope| -> Result<()> {
        let (proj_tx, proj_rx) = mpsc::channel();
        let (fail_tx, fail_rx) = mpsc::channel();
        let exec_ref = &executor;
        let worker = scope.spawn(move || {
            exec_ref.dispatch_batch(Duration::ZERO, |work| {
                approve(work, || {
                    proj_tx.send(()).unwrap();
                    fail_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                    Err(Error::Conflict("projection failed".into()))
                })
            })
        });
        proj_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let barrier_t = scope.spawn(move || {
            exec_ref
                .enter_barrier(range(resource, 0, 1))
                .map(|g| g.receipt())
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while executor.lock()?.active.count_ones() != 2 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        let queued = executor.register(range(resource, 0, 1))?;
        executor.prepared(queued, b'q')?;
        fail_tx.send(()).unwrap();
        assert!(matches!(
            single_outcome(worker.join().unwrap()?).unwrap().1,
            Err(Error::OutcomeUnknown(_))
        ));
        let mut rejected = Vec::new();
        executor.reject_undispatched(|d| rejected.push(d));
        assert_eq!(rejected, [b'q']);
        assert!(matches!(
            barrier_t.join().unwrap(),
            Err(Error::OutcomeUnknown(_))
        ));
        Ok(())
    })?;
    assert!(executor.is_closed_and_idle()?);
    assert!(matches!(
        executor.pending_status(),
        Err(Error::OutcomeUnknown(_))
    ));
    drop((executor, store));
    let store = reopen_pool(dir.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |_, _, d| {
            recovered.push((d.order, d.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(recovered, [(1, b'u')]);
    Ok(())
}
