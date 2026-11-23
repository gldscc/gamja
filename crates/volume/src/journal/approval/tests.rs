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
            Shard::create(&paths[0], store.clone(), 0, 4 << 20)?,
            Shard::create(&paths[1], store.clone(), 1, 4 << 20)?,
        ],
        0,
        |_, _, _| unreachable!("new journal is empty"),
    )?;

    let checkpoint_writer = store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let (staged, ready) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let journal_ref = &journal;
        let slow = scope.spawn(move || {
            journal_ref.approve(7, &mut edit(0), |shard| {
                let _append = shard.append(b"unpublished")?;
                staged.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Err(Error::Conflict("abandon staged append".into()))
            })
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();
        let first = journal.approve(7, &mut edit(1), |shard| {
            assert!(matches!(
                journal.approve(7, &mut edit(0), |_| panic!(
                    "both approval lanes are occupied"
                )),
                Err(Error::ResourceExhausted(_))
            ));
            shard.append(b"first")
        });
        resume.send(()).unwrap();
        assert!(matches!(slow.join().unwrap(), Err(Error::Conflict(_))));
        let (lane, first) = first?;
        assert_eq!(lane, 1);
        assert_eq!(Decision::decode(&first)?.order, 1);
        Ok(())
    })?;
    checkpoint_writer.abort()?;
    drop((journal, store));

    let payload = paths[0].join("payload");
    assert!(payload.metadata()?.len() > crate::PAGE_BYTES as u64);
    let store = reopen_pool(directory.path());
    let open_lanes = |store: &std::sync::Arc<crate::Store>| -> Result<[Shard; 2]> {
        Ok([
            Shard::open(&paths[0], store.clone(), 0)?,
            Shard::open(&paths[1], store.clone(), 1)?,
        ])
    };
    let mut first_orders = Vec::new();
    let journal = ApprovalJournal::recover(open_lanes(&store)?, 0, |lane, _, decision| {
        first_orders.push((lane, decision.order));
        Ok(())
    })?;
    assert_eq!(first_orders, [(1, 1)]);
    assert_eq!(payload.metadata()?.len(), crate::PAGE_BYTES as u64);
    journal.approve(8, &mut edit(2), |shard| shard.append(b"second"))?;
    journal.approve(8, &mut edit(3), |shard| shard.append(b"third"))?;
    drop((journal, store));

    let store = reopen_pool(directory.path());
    let mut recovered = Vec::new();
    let journal = ApprovalJournal::recover(open_lanes(&store)?, 0, |lane, record, decision| {
        recovered.push((
            lane,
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
    let (_, fourth) = journal.approve(8, &mut edit(4), |shard| shard.append(b"fourth"))?;
    assert_eq!(Decision::decode(&fourth)?.order, 4);
    Ok(())
}
