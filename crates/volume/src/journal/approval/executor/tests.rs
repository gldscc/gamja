use super::*;
use crate::journal::{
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

fn approve(work: Work<'_, u8>, project: impl FnOnce() -> Result<()>) -> Result<u64> {
    let Work::Mutation(byte, publication) = work else {
        panic!("expected mutation");
    };
    let mut encoded = [0; Decision::HEADER_BYTES + 1];
    encoded[Decision::HEADER_BYTES] = byte;
    let (_, record) = publication.approve(
        &mut encoded,
        |shard| shard.append(&[byte]),
        || Ok(23),
        |_, _| project(),
    )?;
    Ok(Decision::decode(&record)?.order)
}

#[test]
fn saturated_lanes_keep_mutations_queued_and_flush_waits_for_projection() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create(&a, store.clone(), 0, 4 << 20)?,
            Shard::create(&b, store.clone(), 1, 4 << 20)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 8>::new(journal)?;
    let write = executor.register(range(Resource::Volume(7), 0, 1))?;
    let flush = executor.register(range(Resource::Volume(7), 0, u64::MAX))?;
    let later = executor.register(range(Resource::Volume(7), 1, 2))?;
    executor.barrier(flush, 0)?;
    executor.prepared(later, b'd')?;
    assert!(
        executor
            .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                unreachable!("flush must wait for the body that is still preparing")
            })?
            .is_none()
    );

    executor.prepared(write, b'a')?;
    let peer = executor.register(range(Resource::File(4, 11), 0, 4096))?;
    executor.prepared(peer, b'b')?;
    let checkpoint_writer = store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (first_started, first_projecting) = mpsc::channel();
        let (first_resume, first_release) = mpsc::channel();
        let executor = &executor;
        let first = scope.spawn(move || {
            executor.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, write);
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

        let (peer_started, peer_projecting) = mpsc::channel();
        let (peer_resume, peer_release) = mpsc::channel();
        let second = scope.spawn(move || {
            executor.dispatch(Duration::ZERO, |receipt, work| {
                assert_eq!(receipt, peer);
                approve(work, || {
                    peer_started.send(()).unwrap();
                    peer_release.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            })
        });
        peer_projecting
            .recv_timeout(Duration::from_secs(3))
            .unwrap();

        let object = executor.register(range(Resource::Object(5, "key"), 0, 1))?;
        executor.prepared(object, b'c')?;
        let other_flush = executor.register(range(Resource::Volume(8), 0, u64::MAX))?;
        executor.barrier(other_flush, 0)?;
        let (receipt, outcome) = executor
            .dispatch(Duration::ZERO, |_, work| {
                assert!(matches!(work, Work::Barrier(0)));
                Ok(())
            })?
            .expect("independent flush does not need an approval lane");
        assert_eq!(receipt, other_flush);
        outcome?;
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("both physical lanes are occupied")
                })?
                .is_none()
        );

        peer_resume.send(()).unwrap();
        assert_eq!(second.join().unwrap()?.unwrap().1?, 2);
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("object should remain queued and dispatch on the recycled peer lane");
        assert_eq!(receipt, object);
        assert_eq!(result?, 3);
        assert!(
            executor
                .dispatch(Duration::ZERO, |_, _| -> Result<()> {
                    unreachable!("the first write has not published its read view")
                })?
                .is_none()
        );

        first_resume.send(()).unwrap();
        assert_eq!(first.join().unwrap()?.unwrap().1?, 1);
        let (receipt, result) = executor
            .dispatch(Duration::from_secs(1), |_, work| {
                assert!(matches!(work, Work::Barrier(0)));
                Ok(())
            })?
            .expect("the first write settled");
        assert_eq!(receipt, flush);
        result?;
        let (receipt, result) = executor
            .dispatch(Duration::ZERO, |_, work| approve(work, || Ok(())))?
            .expect("a later write cannot pass its flush");
        assert_eq!(receipt, later);
        assert_eq!(result?, 4);
        Ok(())
    })?;
    checkpoint_writer.abort()?;
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |payload, _, decision| {
            let mut body = [0; 1];
            payload.read(&mut body)?;
            assert_eq!(&body, decision.mutation);
            recovered.push((decision.order, decision.epoch, decision.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(
        recovered,
        [(1, 23, b'a'), (2, 23, b'b'), (3, 23, b'c'), (4, 23, b'd')]
    );
    Ok(())
}

#[test]
fn epoch_is_checked_after_staging_and_uncertain_projection_fences_successors() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let [a, b] = [directory.path().join("a"), directory.path().join("b")];
    let store = create_pool(directory.path());
    let journal = ApprovalJournal::recover(
        [
            Shard::create(&a, store.clone(), 0, 4 << 20)?,
            Shard::create(&b, store.clone(), 1, 4 << 20)?,
        ],
        |_, _, _| unreachable!("new journal is empty"),
    )?;
    let executor = Executor::<_, _, 3>::new(journal)?;
    let resource = Resource::Volume(5);
    let stale = executor.register(range(resource, 0, 1))?;
    let uncertain = executor.register(range(resource, 0, 1))?;
    let successor = executor.register(range(resource, 0, 1))?;
    executor.prepared(stale, b'x')?;
    executor.prepared(uncertain, b'y')?;
    executor.barrier(successor, 0)?;

    let (receipt, result) = executor
        .dispatch(Duration::ZERO, |_, work| {
            let Work::Mutation(_, publication) = work else {
                unreachable!()
            };
            let staged = Cell::new(false);
            let mut encoded = [0; Decision::HEADER_BYTES + 1];
            publication.approve(
                &mut encoded,
                |shard| {
                    let append = shard.append(b"old owner")?;
                    staged.set(true);
                    Ok(append)
                },
                || {
                    assert!(staged.get());
                    Err(Error::Conflict("old epoch".into()))
                },
                |_, _| unreachable!("stale epoch must not reach publication"),
            )?;
            Ok(())
        })?
        .unwrap();
    assert_eq!(receipt, stale);
    assert!(matches!(result, Err(Error::Conflict(_))));

    let (receipt, result) = executor
        .dispatch(Duration::ZERO, |_, work| {
            approve(work, || {
                Err(Error::Conflict("projection interrupted".into()))
            })
        })?
        .unwrap();
    assert_eq!(receipt, uncertain);
    assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        executor.dispatch(Duration::ZERO, |_, _| -> Result<()> {
            unreachable!("a successor cannot observe an uncertain predecessor")
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    drop((executor, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open(&a, store.clone(), 0)?,
            Shard::open(&b, store, 1)?,
        ],
        |_, _, decision| {
            recovered.push((decision.order, decision.mutation[0]));
            Ok(())
        },
    )?;
    assert_eq!(recovered, [(1, b'y')]);
    Ok(())
}
