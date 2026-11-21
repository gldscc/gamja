use crate::{
    Error, PAGE_BYTES, Result, Store,
    device::{FaultAction, FaultInjection, Group},
    journal::{SLOTS, Shard},
    transaction::Snapshot,
};
use std::{path::Path, sync::Arc, time::Duration};

const FIRST: &[u8] = b"first approved overwrite";
const SECOND: &[u8] = b"second approved overwrite";

fn fixture(directory: &Path) -> Result<(Arc<Store>, Shard)> {
    let store = Arc::new(Store::new(
        Group::create_image_with_banked_witnesses(directory.join("pool"), 64 << 20)?,
        Default::default(),
    )?);
    let shard = Shard::create_segmented(&directory.join("files"), store.clone(), 5)?;
    Ok((store, shard))
}

fn reopen(directory: &Path) -> Result<(Arc<Store>, Shard)> {
    let store = Arc::new(Store::new(
        Group::open(&[directory.join("pool")])?,
        Default::default(),
    )?);
    let shard = Shard::open(&directory.join("files"), store.clone(), 5)?;
    Ok((store, shard))
}

fn assert_pair(snapshot: &Snapshot) -> Result<()> {
    assert_eq!(snapshot.get(b"a")?.unwrap().as_ref(), FIRST);
    assert_eq!(snapshot.get(b"b")?.unwrap().as_ref(), SECOND);
    Ok(())
}

#[test]
fn derived_pair_halves_volume_syncs_with_identical_checkpoint_values() -> Result<()> {
    let mut syncs = [0; 2];
    for (index, derived) in [false, true].into_iter().enumerate() {
        let dir = tempfile::tempdir()?;
        let (store, shard) = fixture(dir.path())?;
        let a = shard.append(FIRST)?.publish(FIRST)?;
        let b = shard.append(SECOND)?.publish(SECOND)?;
        let base = store.generation()?;
        let before = store.telemetry().commit.io.flush_calls;
        let old = store.snapshot()?;
        let first = |tx: &mut crate::Transaction<'_>| {
            // Use explicit syncs in both arms, including on Linux with range writes.
            tx.inject_fault(Some(FaultInjection {
                event: usize::MAX,
                action: FaultAction::FailBefore,
            }))?;
            tx.put(b"a", FIRST)
        };
        let visible = if derived {
            shard.derive_prefix(a.approved_extent(), a.approved_extent(), first)?
        } else {
            shard.checkpoint_prefix(a.approved_extent(), a.approved_extent(), |cut| {
                let mut tx = store.begin_write()?;
                first(&mut tx)?;
                cut(&mut tx)?;
                tx.commit().map(|_| ())
            })?;
            store.generation()?
        };
        assert_eq!(visible, base + 1);
        assert_eq!(store.generation()?, if derived { base } else { visible });
        assert!(old.get(b"a")?.is_none());
        let interim = store.snapshot()?;
        assert_eq!(interim.generation(), visible);
        assert_eq!(interim.get(b"a")?.unwrap().as_ref(), FIRST);
        assert_eq!(shard.checkpoint_sequence(&interim)?, 1);
        assert_eq!(shard.projection_frontiers()?, (1, u64::from(!derived)));
        let second = |tx: &mut crate::Transaction<'_>| {
            assert_eq!(tx.get(b"a")?.unwrap().as_ref(), FIRST);
            tx.put(b"b", SECOND)
        };
        if derived {
            assert_eq!(
                shard.certify_derived_prefix(b.approved_extent(), b.approved_extent(), second)?,
                base + 2
            );
        } else {
            shard.checkpoint_prefix(b.approved_extent(), b.approved_extent(), |cut| {
                let mut tx = store.begin_write()?;
                second(&mut tx)?;
                cut(&mut tx)?;
                tx.commit().map(|_| ())
            })?;
        }
        assert_eq!(store.generation()?, base + 2);
        syncs[index] = store.telemetry().commit.io.flush_calls - before;
        assert_pair(&store.snapshot()?)?;
        assert!(interim.get(b"b")?.is_none());
        assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 2);
        assert_eq!(shard.projection_frontiers()?, (2, 2));
        drop((old, interim, a, b, shard, store));

        let (store, shard) = reopen(dir.path())?;
        assert_eq!(store.generation()?, base + 2);
        assert_pair(&store.snapshot()?)?;
        assert!(!shard.has_pending()?);
    }
    assert_eq!(syncs, [4, 2]);
    Ok(())
}

#[test]
fn unpromoted_replayable_root_reopens_at_its_external_proof() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, shard) = fixture(dir.path())?;
    let a = shard.append(FIRST)?.publish(FIRST)?;
    let base = store.generation()?;
    assert_eq!(
        shard.derive_prefix(a.approved_extent(), a.approved_extent(), |tx| tx
            .put(b"a", FIRST))?,
        base + 1
    );
    assert_eq!(store.get(b"a")?.unwrap().as_ref(), FIRST);
    assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 1);
    assert_eq!(shard.projection_frontiers()?, (1, 0));
    drop((a, shard, store));

    let (store, shard) = reopen(dir.path())?;
    assert_eq!(store.generation()?, base);
    assert!(store.get(b"a")?.is_none());
    assert_eq!(shard.projection_frontiers()?, (0, 0));
    assert_eq!(
        shard.checkpoint(1, |tx, record| {
            let mut payload = [0; FIRST.len()];
            shard.read_payload(record.extent(), &mut payload)?;
            tx.put(b"a", &payload)
        })?,
        1
    );
    assert_eq!(store.generation()?, base + 1);
    assert_eq!(store.get(b"a")?.unwrap().as_ref(), FIRST);
    assert!(!shard.has_pending()?);
    Ok(())
}

#[test]
fn second_certification_failure_reopens_base_or_the_full_cursor_cut() -> Result<()> {
    let mut last_witness = None;
    for action in [
        None,
        Some(FaultAction::FailBefore),
        Some(FaultAction::FailAfter),
    ] {
        let dir = tempfile::tempdir()?;
        let (store, shard) = fixture(dir.path())?;
        let a = shard.append(FIRST)?.publish(FIRST)?;
        let b = shard.append(SECOND)?.publish(SECOND)?;
        let base = store.generation()?;
        shard.derive_prefix(a.approved_extent(), a.approved_extent(), |tx| {
            tx.put(b"a", FIRST)
        })?;

        let (event, inject) = match action {
            None => (usize::MAX, FaultAction::FailBefore),
            Some(FaultAction::FailBefore) => (1, FaultAction::FailBefore),
            Some(FaultAction::FailAfter) => (last_witness.unwrap(), FaultAction::FailAfter),
            Some(FaultAction::Tear { .. }) => unreachable!(),
        };
        let result =
            shard.certify_derived_prefix(b.approved_extent(), b.approved_extent(), |second| {
                second.put(b"b", SECOND)?;
                second.inject_fault(Some(FaultInjection {
                    event,
                    action: inject,
                }))
            });
        if action.is_none() {
            assert_eq!(result?, base + 2);
            last_witness = Some(store.inner.group.lock().unwrap().io_events());
        } else {
            assert!(result.is_err());
            assert!(store.is_fenced());
            assert_eq!(store.inner.group.lock().unwrap().io_events(), event);
        }
        drop((a, b, shard, store));

        let (store, shard) = reopen(dir.path())?;
        let snapshot = store.snapshot()?;
        let cut = shard.checkpoint_sequence(&snapshot)?;
        if matches!(action, Some(FaultAction::FailBefore)) {
            assert_eq!(cut, 0);
            assert_eq!(snapshot.generation(), base);
            assert!(snapshot.get(b"a")?.is_none());
            assert!(snapshot.get(b"b")?.is_none());
            drop(snapshot);
            assert_eq!(
                shard.checkpoint(2, |tx, record| {
                    let (key, expected) = if record.sequence() == 1 {
                        (b"a", FIRST)
                    } else {
                        (b"b", SECOND)
                    };
                    let mut payload = vec![0; expected.len()];
                    shard.read_payload(record.extent(), &mut payload)?;
                    assert_eq!(payload, expected);
                    tx.put(key, &payload)
                })?,
                2
            );
        } else {
            assert_eq!(snapshot.generation(), base + 2);
            assert_eq!(cut, 2);
        }
        assert_pair(&store.snapshot()?)?;
        assert_eq!(shard.checkpoint_sequence(&store.snapshot()?)?, 2);
        assert!(!shard.has_pending()?);
    }
    Ok(())
}

#[test]
fn ring_reuse_waits_for_the_certified_frontier() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, shard) = fixture(dir.path())?;
    let a = shard.append(FIRST)?.publish(FIRST)?;
    let b = shard.append(SECOND)?.publish(SECOND)?;
    shard.derive_prefix(a.approved_extent(), a.approved_extent(), |tx| {
        tx.put(b"a", FIRST)
    })?;
    let live = store.snapshot()?;
    assert_eq!(shard.checkpoint_sequence(&live)?, 1);
    assert_eq!(shard.projection_frontiers()?, (1, 0));
    for sequence in 3..=SLOTS {
        let tail = shard.append(&sequence.to_be_bytes())?.publish(b"pending")?;
        assert_eq!(tail.sequence(), sequence);
    }
    assert!(matches!(
        shard.append(b"attempted reuse"),
        Err(Error::ResourceExhausted(_))
    ));
    let mut seen = 0;
    shard.visit_pending(|record| {
        seen += 1;
        assert_eq!(record.sequence(), seen);
        if seen == 1 {
            let mut payload = [0; FIRST.len()];
            shard.read_payload(record.extent(), &mut payload)?;
            assert_eq!(payload, FIRST);
        }
        Ok(())
    })?;
    assert_eq!(seen, SLOTS);

    shard.certify_derived_prefix(b.approved_extent(), b.approved_extent(), |tx| {
        tx.put(b"b", SECOND)
    })?;
    assert_eq!(shard.projection_frontiers()?, (2, 2));
    for sequence in [SLOTS + 1, SLOTS + 2] {
        assert_eq!(
            shard
                .append(&sequence.to_be_bytes())?
                .publish(b"wrapped")?
                .sequence(),
            sequence
        );
    }
    assert!(matches!(
        shard.append(b"attempted third reuse"),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(shard.checkpoint_sequence(&live)?, 1);
    assert_eq!(live.get(b"a")?.unwrap().as_ref(), FIRST);
    assert!(live.get(b"b")?.is_none());
    drop((live, a, b, store, shard));

    let (store, shard) = reopen(dir.path())?;
    assert_pair(&store.snapshot()?)?;
    assert_eq!(shard.projection_frontiers()?, (2, 2));
    let mut next = 3;
    shard.visit_pending(|record| {
        assert_eq!(record.sequence(), next);
        let mut payload = [0; 8];
        shard.read_payload(record.extent(), &mut payload)?;
        assert_eq!(payload, next.to_be_bytes());
        next += 1;
        Ok(())
    })?;
    assert_eq!(next, SLOTS + 3);
    Ok(())
}

#[test]
fn abort_restores_live_allocator_and_ordinary_writers_promote() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, shard) = fixture(dir.path())?;
    let accepted = [7; PAGE_BYTES];
    let a = shard.append(&accepted)?.publish(FIRST)?;
    let base = store.generation()?;
    let mut first = store.begin_replayable_write()?;
    let at = first.append_bytes(&accepted)?;
    first.put(b"a", &at.encode())?;
    first.derive_replayable()?;
    let live = store.snapshot()?;
    let tail = store.stats()?.devices[0].append_tail;

    let mut rejected = store.begin_replayable_write()?;
    let discarded = rejected.append_bytes(&[9; PAGE_BYTES])?;
    let excessive = vec![0; rejected.limits().max_write_bytes + 1];
    assert!(matches!(
        rejected.put(b"reject", &excessive),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(rejected.commit().is_err());
    assert_eq!(store.stats()?.devices[0].append_tail, tail);
    let mut body = [0; PAGE_BYTES];
    live.read_bytes(at, &mut body)?;
    assert_eq!(body, accepted);

    let mut retry = store.begin_replayable_write()?;
    assert_eq!(retry.append_bytes(&[8; PAGE_BYTES])?, discarded);
    assert!(matches!(retry.derive_replayable(), Err(Error::Conflict(_))));
    assert_eq!(store.stats()?.devices[0].append_tail, tail);
    assert_eq!(store.generation()?, base);

    let mut unrelated = store.begin_write()?;
    assert_eq!(unrelated.generation(), base + 1);
    unrelated.put(b"unrelated", b"durable")?;
    assert_eq!(unrelated.commit()?, base + 2);
    live.read_bytes(at, &mut body)?;
    assert_eq!(body, accepted);
    drop((a, live, shard, store));

    let (store, _) = reopen(dir.path())?;
    store.snapshot()?.read_bytes(at, &mut body)?;
    assert_eq!(body, accepted);
    assert_eq!(store.get(b"unrelated")?.unwrap().as_ref(), b"durable");
    Ok(())
}

#[test]
fn drain_promotes_without_bypassing_reader_pins_after_a_timeout() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, shard) = fixture(dir.path())?;
    let a = shard.append(FIRST)?.publish(FIRST)?;
    let base = store.generation()?;
    let mut first = store.begin_replayable_write()?;
    first.put(b"a", FIRST)?;
    first.derive_replayable()?;
    let pinned = store.snapshot()?;
    assert!(store.drain(Duration::ZERO).is_err());
    drop(pinned);
    assert!(matches!(
        store.collect_segments(|_, _| Ok(())),
        Err(Error::Conflict(_))
    ));
    assert_eq!(store.drain(Duration::from_secs(1))?, base + 1);
    drop((a, shard, store));

    let (store, _) = reopen(dir.path())?;
    assert_eq!(store.generation()?, base + 1);
    assert_eq!(store.get(b"a")?.unwrap().as_ref(), FIRST);
    Ok(())
}
