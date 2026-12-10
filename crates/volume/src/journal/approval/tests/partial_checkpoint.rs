//! Restart recovery of publication batches whose head a bounded checkpoint already covered.

use super::*;
use crate::journal::{offsets, proof};

type Log = Vec<(u64, u64, Vec<u8>)>;

/// Observable restart state: (last order, projected order, uncheckpointed log, head overrides).
type Image = (u64, u64, Log, usize);

const PAYLOADS: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];

fn reopen(dir: &std::path::Path) -> Result<(Arc<Store>, ApprovalJournal)> {
    let store = reopen_pool(dir);
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    Ok((store, journal))
}

fn image(store: &Store, journal: &ApprovalJournal) -> Result<Image> {
    Ok((
        journal.last_order(),
        journal.projected_order(),
        log_terms(journal)?,
        batch_head_keys(store)?,
    ))
}

fn entries(orders: std::ops::RangeInclusive<u64>) -> Log {
    orders
        .map(|order| (order, 1, PAYLOADS[order as usize - 1].to_vec()))
        .collect()
}

/// Publish orders `1..=len` as one batch, trim it to `kept` survivors, project them all, and
/// checkpoint at most `bound` records.
fn seed(dir: &std::path::Path, len: u64, kept: u64, bound: usize) -> Result<usize> {
    let store = create_pool(dir);
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    let batch: Vec<_> = (1..=len)
        .map(|order| replicated(order, 1, PAYLOADS[order as usize - 1]))
        .collect();
    journal.append_replicated(&batch)?;
    if kept < len {
        journal.truncate_after(kept)?;
    }
    journal.project_through(kept, |_, _, _| Ok(()))?;
    let count = journal
        .checkpoint(bound, |tx, _, _, _| Ok(tx), |_| Ok(()))?
        .count();
    Ok(count)
}

/// Reopen twice to prove replay idempotence, then project and checkpoint the remainder, which
/// must retire every override and survive one more restart.
fn assert_recovers(dir: &std::path::Path, trimmed: bool, kept: u64, covered: u64) -> Result<()> {
    let (store, journal) = reopen(dir)?;
    let first = image(&store, &journal)?;
    let overrides = usize::from(trimmed && covered < kept);
    assert_eq!(
        first,
        (kept, covered, entries(covered + 1..=kept), overrides),
        "kept {kept} covered {covered}"
    );
    drop((journal, store));
    let (store, journal) = reopen(dir)?;
    assert_eq!(image(&store, &journal)?, first, "replay is not idempotent");

    journal.project_through(kept, |_, _, _| Ok(()))?;
    let rest = (kept - covered) as usize;
    if rest > 0 {
        assert_eq!(checkpoint_committed(&journal)?, rest);
    }
    assert_eq!(batch_head_keys(&store)?, 0);
    journal.append_replicated(&[replicated(kept + 1, 2, b"next")])?;
    drop((journal, store));
    let (store, journal) = reopen(dir)?;
    assert_eq!(
        image(&store, &journal)?,
        (kept + 1, kept, vec![(kept + 1, 2, b"next".to_vec())], 0)
    );
    Ok(())
}

/// Reopen succeeds after a bounded checkpoint that stops on the first member, inside, on the
/// exact end of a normal or shortened batch, and the uncovered remainder replays intact.
#[test]
fn bounded_checkpoint_inside_normal_or_trimmed_batch_recovers_exact_remainder() -> Result<()> {
    // (published members, surviving members after trim, checkpoint bound)
    for (len, kept, bound) in [
        (3, 3, 1),
        (3, 3, 2),
        (3, 3, 3),
        (3, 2, 1),
        (3, 2, 2),
        (4, 3, 1),
        (4, 3, 2),
        (4, 1, 1),
    ] {
        let dir = tempfile::tempdir()?;
        let covered = seed(dir.path(), len, kept, bound)?;
        assert_eq!(covered, bound.min(kept as usize));
        assert_recovers(dir.path(), kept < len, kept, covered as u64)?;
    }
    Ok(())
}

/// A crash at every durable I/O step of the bounded checkpoint commit leaves either the old or
/// the new cut, and both recover the exact uncovered remainder of the trimmed batch.
#[test]
fn crash_at_each_bounded_checkpoint_step_recovers_remainder() -> Result<()> {
    let checkpoint = |dir: &std::path::Path, fault: Option<FaultInjection>| -> Result<usize> {
        let store = create_pool(dir);
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        journal.append_replicated(&[
            replicated(1, 1, b"a"),
            replicated(2, 1, b"b"),
            replicated(3, 1, b"c"),
            replicated(4, 1, b"stale-d"),
        ])?;
        journal.truncate_after(3)?;
        journal.project_through(3, |_, _, _| Ok(()))?;
        {
            let mut tx = store.begin_write()?;
            tx.inject_fault(fault)?;
            tx.abort()?;
        }
        let result = journal.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()));
        let events = store.inner.group.lock().unwrap().io_events();
        assert_eq!(result.is_err(), fault.is_some());
        Ok(events)
    };
    let dir = tempfile::tempdir()?;
    let events = checkpoint(dir.path(), None)?;
    assert_recovers(dir.path(), true, 3, 1)?;
    for event in 1..=events {
        for action in [FaultAction::FailBefore, FaultAction::FailAfter] {
            let dir = tempfile::tempdir()?;
            checkpoint(dir.path(), Some(FaultInjection { event, action }))?;
            let (store, journal) = reopen(dir.path())?;
            let covered = journal.projected_order();
            assert!(covered <= 1, "event {event}");
            drop((journal, store));
            assert_recovers(dir.path(), true, 3, covered)?;
        }
    }
    Ok(())
}

/// A trim interrupted after its marker, on a batch whose head is already checkpointed, settles
/// on reopen and keeps exactly the surviving uncheckpointed members.
#[test]
fn interrupted_trim_after_partial_checkpoint_settles_remainder() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    journal.append_replicated(&[
        replicated(1, 1, b"a"),
        replicated(2, 1, b"b"),
        replicated(3, 1, b"stale-c"),
        replicated(4, 1, b"stale-d"),
    ])?;
    journal.project_through(2, |_, _, _| Ok(()))?;
    assert_eq!(
        journal
            .checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count(),
        1
    );
    journal.lanes[0].trim_after_crash_before_clear(2)?;
    drop((journal, store));
    assert_recovers(dir.path(), true, 2, 1)
}

/// A checkpointed head proves its batch was fully published, so a hole in the uncheckpointed
/// remainder, or a missing first remaining member, still fails closed as a proof gap.
#[test]
fn missing_member_after_partial_checkpoint_fails_closed() -> Result<()> {
    for missing in [2u64, 3] {
        let dir = tempfile::tempdir()?;
        assert_eq!(seed(dir.path(), 3, 3, 1)?, 1);
        {
            let store = reopen_pool(dir.path());
            let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
            proof::clear_slot(&journal.lanes[0].io.log, offsets(missing)[0])?;
            journal.lanes[0].io.log.sync_data()?;
        }
        let store = reopen_pool(dir.path());
        assert!(
            matches!(
                open_pair(&store, false, |_, _, _| unreachable!()),
                Err(Error::Corruption(m)) if m == "shard publication has a gap"
            ),
            "missing {missing}"
        );
    }
    Ok(())
}
