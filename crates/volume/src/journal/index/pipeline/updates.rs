use super::*;
use crate::device::{FaultAction, FaultInjection, Group};
use std::{os::unix::fs::FileExt, path::Path};

fn open(root: &Path, limits: Limits) -> Result<(Arc<Store>, PipelinePageIndex)> {
    let store = Arc::new(Store::new(Group::open(&[root.join("pool")])?, limits)?);
    let index = PipelinePageIndex::open(&root.join("journal"), store.clone(), 3)?;
    Ok((store, index))
}

fn seed(root: &Path, limits: Limits) -> Result<(Arc<Store>, PipelinePageIndex)> {
    let store = Arc::new(Store::new(
        Group::create_image_with_banked_witnesses(root.join("pool"), 64 << 20)?,
        limits,
    )?);
    let journal = PipelineShard::create_grouped(&root.join("journal"), store.clone(), 3, 8)?;
    let mut index = PipelinePageIndex::new(journal)?;
    assert!(index.reserve_approvals(1)?);
    index.put_pair([(b"left", &[7; PAGE_BYTES]), (b"right", &[9; PAGE_BYTES])])?;
    assert!(index.reserve_approvals(1)?);
    index.stage(b"keep", &[11; PAGE_BYTES])?;
    index.finish()?;
    Ok((store, index))
}

fn update(index: &mut PipelinePageIndex) -> Result<()> {
    index.update_pages(
        WriteCost {
            operations: 2,
            bytes: 2 * PipelinePageIndex::key_overhead() + 9 + PAGE_BYTES,
        },
        |put| {
            put(b"left", Some(&[17; PAGE_BYTES]))?;
            put(b"right", None)
        },
    )
}

fn visible(index: &PipelinePageIndex) -> Result<[u8; 3]> {
    let mut contents = [0; 3];
    let mut page = [0; PAGE_BYTES];
    for (key, value) in [b"left".as_slice(), b"right", b"keep"]
        .into_iter()
        .zip(&mut contents)
    {
        index.read_page(key, &mut page)?;
        *value = page[0];
        assert!(page.iter().all(|byte| *byte == *value));
    }
    Ok(contents)
}

#[test]
fn checkpointed_locator_reads_and_reopens_with_one_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let limits = Limits {
        max_read_views: 1,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        limits.clone(),
    )?);
    let journal = PipelineShard::create(&root.join("journal"), store.clone(), 3, 8)?;
    let mut index = PipelinePageIndex::new(journal)?;
    assert!(index.reserve_approvals(1)?);
    index.stage(b"left", &[7; PAGE_BYTES])?;
    index.finish()?;
    assert_eq!(index.checkpoint()?, 1);
    assert_eq!(index.journal.pending_approvals(), 0);
    let (key, end) = index.key(b"left")?;
    assert_eq!(
        store.get(&key[..end])?.unwrap().len(),
        Extent::ENCODED_BYTES
    );
    assert_eq!(visible(&index)?, [7, 0, 0]);
    drop((index, store));

    let (store, index) = open(root, limits)?;
    assert_eq!(visible(&index)?, [7, 0, 0]);
    assert_eq!(store.activity().read_views, 0);
    Ok(())
}

fn empty_pipeline(root: &Path, grouped: bool) -> Result<(Arc<Store>, PipelinePageIndex)> {
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let path = root.join("journal");
    let journal = if grouped {
        PipelineShard::create_grouped(&path, store.clone(), 3, 8)?
    } else {
        PipelineShard::create(&path, store.clone(), 3, 8)?
    };
    Ok((store, PipelinePageIndex::new(journal)?))
}

fn near_checkpoint_window(root: &Path) -> Result<(Arc<Store>, PipelinePageIndex)> {
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits {
            cache_bytes: 0,
            ..Limits::default()
        },
    )?);
    let journal =
        PipelineShard::create_grouped(&root.join("journal"), store.clone(), 3, SLOTS + 2)?;
    let mut index = PipelinePageIndex::new(journal)?;
    for _ in 0..SLOTS - 4 {
        assert!(index.reserve_approvals(1)?);
        index.stage(b"left", &[7; PAGE_BYTES])?;
        index.finish()?;
    }
    Ok((store, index))
}

#[test]
fn detached_checkpoint_releases_hard_window_without_discarding_a_newer_tail() -> Result<()> {
    use std::{sync::mpsc, thread, time::Instant};

    let temp = tempfile::tempdir()?;
    let (store, mut index) = near_checkpoint_window(temp.path())?;
    let plan = index.prepare_background_checkpoint()?.unwrap();
    let stale = index.prepare_background_checkpoint()?.unwrap();
    let group = store.inner.group.lock().unwrap();
    thread::scope(|threads| -> Result<()> {
        let background = threads.spawn(|| plan.commit());
        let deadline = Instant::now() + Duration::from_secs(2);
        while store.activity().transactions == 0 {
            assert!(
                Instant::now() < deadline,
                "background never admitted its writer"
            );
            thread::yield_now();
        }
        // The writer cannot take the Group lock. Existing approvals and reads still progress.
        for _ in 0..4 {
            assert!(index.reserve_approvals(1)?);
            index.stage(b"left", &[9; PAGE_BYTES])?;
            index.finish()?;
        }
        assert_eq!(visible(&index)?, [9, 0, 0]);
        let (entered, entering) = mpsc::channel();
        let (finished, finishing) = mpsc::channel();
        let foreground_index = &mut index;
        let foreground = threads.spawn(move || {
            entered.send(()).unwrap();
            let result = foreground_index.reserve_approvals(1);
            finished.send(()).unwrap();
            result
        });
        entering.recv_timeout(Duration::from_secs(2)).unwrap();
        let still_waiting = finishing.recv_timeout(Duration::from_millis(20)).is_err();
        drop(group);
        assert!(still_waiting);
        assert_eq!(background.join().unwrap()?, (SLOTS - 4) as usize);
        assert!(foreground.join().unwrap()?);
        Ok(())
    })?;
    assert_eq!(stale.commit()?, 0);
    assert_eq!(index.journal.pending_approvals(), 4);
    assert_eq!(visible(&index)?, [9, 0, 0]);
    drop((index, store));
    let (_store, index) = open(temp.path(), Limits::default())?;
    assert_eq!(index.journal.pending_approvals(), 4);
    assert_eq!(visible(&index)?, [9, 0, 0]);
    Ok(())
}

#[test]
fn detached_checkpoint_declines_writer_and_memory_pressure_before_reuse() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (store, mut index) = near_checkpoint_window(temp.path())?;
    let plan = index.prepare_background_checkpoint()?.unwrap();
    let busy = store.begin_write()?;
    assert!(matches!(plan.commit(), Err(Error::ResourceExhausted(_))));
    busy.abort()?;
    let plan = index.prepare_background_checkpoint()?.unwrap();
    let budget =
        store.reserve_memory(store.limits().memory_bytes - store.budget_stats().used_bytes)?;
    assert!(matches!(
        index.prepare_background_checkpoint(),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(plan.commit(), Err(Error::ResourceExhausted(_))));
    drop(budget);
    assert_eq!(index.journal.pending_approvals(), SLOTS - 4);
    assert_eq!(visible(&index)?, [7, 0, 0]);
    let published = index.prepare_background_checkpoint()?.unwrap().commit()?;
    assert_eq!(published, (SLOTS - 4) as usize);
    assert_eq!(index.journal.pending_approvals(), 0);
    // First reclaim after a detached cut must prune addresses before changing the floor.
    for _ in 0..7 {
        assert!(index.reserve_approvals(1)?);
        index.stage(b"right", &[11; PAGE_BYTES])?;
        index.finish()?;
    }
    assert!(index.reuse_status().cycles > 0);
    assert_eq!(visible(&index)?, [7, 11, 0]);
    drop((index, store));
    let (_store, index) = open(temp.path(), Limits::default())?;
    assert_eq!(visible(&index)?, [7, 11, 0]);
    Ok(())
}

#[test]
fn detached_checkpoint_failure_fences_live_install_but_replays_a_newer_proof() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (store, mut index) = near_checkpoint_window(temp.path())?;
    let plan = index.prepare_background_checkpoint()?.unwrap();
    assert!(index.reserve_approvals(1)?);
    index.stage(b"left", &[9; PAGE_BYTES])?;
    let newer = index.journal.finish()?;
    store
        .inner
        .group
        .lock()
        .unwrap()
        .inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
    assert!(plan.commit().is_err());
    assert!(matches!(
        index.install(newer),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(store.activity().journal_appends, 0);
    assert_eq!(index.journal.checkpointed_sequence(), 0);
    drop((index, store));
    let (_store, index) = open(temp.path(), Limits::default())?;
    assert_eq!(index.journal.pending_approvals(), SLOTS - 3);
    assert_eq!(visible(&index)?, [9, 0, 0]);
    Ok(())
}

#[test]
fn pair_projection_failure_preserves_proof_without_an_ack_callback() -> Result<()> {
    for grouped in [false, true] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (store, mut index) = empty_pipeline(root, grouped)?;
        // Only the local index disagrees. The journal still approves sequence one.
        index.live = Live::empty(&store, 1)?;
        let mut callbacks = 0;
        let result = index.approve_pair(
            [(b"left", &[7; PAGE_BYTES]), (b"right", &[9; PAGE_BYTES])],
            || callbacks += 1,
        );
        assert!(matches!(
            result,
            Err(Error::OutcomeUnknown(message)) if message.contains("out-of-order live index projection")
        ));
        assert_eq!(callbacks, 0);
        assert!(index.healthy().is_err());
        assert_eq!(index.journal.pending_approvals(), 1);
        assert_eq!(store.activity().journal_appends, 0);
        drop((index, store));

        let (_store, index) = open(root, Limits::default())?;
        assert_eq!(index.journal.pending_approvals(), 1);
        assert_eq!(visible(&index)?, [7, if grouped { 9 } else { 0 }, 0]);
    }
    Ok(())
}

#[test]
fn pair_callback_unwind_preserves_only_completed_approval() -> Result<()> {
    for grouped in [false, true] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (store, mut index) = empty_pipeline(root, grouped)?;
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            index.approve_pair(
                [(b"left", &[7; PAGE_BYTES]), (b"right", &[9; PAGE_BYTES])],
                || panic!("first approval callback"),
            )
        }));
        assert!(unwound.is_err());
        assert_eq!(store.activity().journal_appends, 0);
        assert_eq!(index.journal.pending_approvals(), 1);
        let right = if grouped { 9 } else { 0 };
        assert_eq!(visible(&index)?, [7, right, 0]);
        assert!(index.reserve_approvals(1)?);
        index.stage(b"keep", &[11; PAGE_BYTES])?;
        index.finish()?;
        drop((index, store));

        let (store, index) = open(root, Limits::default())?;
        assert_eq!(visible(&index)?, [7, right, 11]);
        assert_eq!(index.journal.pending_approvals(), 2);
        assert_eq!(store.activity().journal_appends, 0);
    }
    Ok(())
}

#[test]
fn one_pass_open_reports_later_raw_damage_before_an_earlier_invalid_index_edit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let mut journal = PipelineShard::create(&root.join("journal"), store.clone(), 3, 8)?;
    journal.stage(&[7; PAGE_BYTES], &[0xff])?;
    journal.finish()?;
    journal.stage(&[9; PAGE_BYTES], &[PUT, b'k'])?;
    let offset = journal.finish()?.extent().offset;
    drop(journal);

    let path = root.join("journal");
    assert!(matches!(
        PipelinePageIndex::open(&path, store.clone(), 3),
        Err(Error::Corruption(message)) if message == "invalid journal index key"
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("pipeline"))?;
    file.write_all_at(&[0], offset)?;
    file.sync_all()?;
    drop(file);

    assert!(matches!(
        PipelinePageIndex::open(&path, store.clone(), 3),
        Err(Error::Corruption(message)) if message == "approved pipeline body digest differs"
    ));
    assert_eq!(store.activity().read_views, 0);
    Ok(())
}

#[test]
fn wide_update_publishes_with_the_checkpoint_or_splits_at_the_existing_limit() -> Result<()> {
    for (max_write_operations, commits) in [(8, 1), (5, 3)] {
        let dir = tempfile::tempdir()?;
        let limits = Limits {
            max_write_operations,
            ..Limits::default()
        };
        let (store, mut index) = seed(dir.path(), limits.clone())?;
        let before = store.generation()?;
        update(&mut index)?;
        assert_eq!(store.generation()? - before, commits);
        assert_eq!(visible(&index)?, [17, 0, 11]);
        drop((index, store));
        let (_store, index) = open(dir.path(), limits)?;
        assert_eq!(visible(&index)?, [17, 0, 11]);
        assert_eq!(index.journal.pending_approvals(), 0);
    }
    Ok(())
}

#[test]
fn appended_page_budget_splits_only_after_the_fused_transaction_rolls_back() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_bytes: 4 * PAGE_BYTES,
        ..Limits::default()
    };
    let (store, mut index) = seed(dir.path(), limits.clone())?;
    // Place the checkpoint cursor and page references in separate tree leaves.
    for key in 0..48 {
        store.transaction(|tx| tx.put(&[0x80, 0xff, key], &[1; 192]))?;
    }
    let before = store.generation()?;
    let attempts = std::cell::Cell::new(0);
    index.update_pages(
        WriteCost {
            operations: 2,
            bytes: 2 * PipelinePageIndex::key_overhead() + 9 + PAGE_BYTES,
        },
        |put| {
            attempts.set(attempts.get() + 1);
            put(b"left", Some(&[17; PAGE_BYTES]))?;
            put(b"right", None)
        },
    )?;
    assert_eq!(attempts.get(), 2);
    assert_eq!(store.generation()? - before, 2);
    assert!(!store.is_fenced());
    drop((index, store));
    let (_store, index) = open(dir.path(), limits)?;
    assert_eq!(visible(&index)?, [17, 0, 11]);
    assert_eq!(index.journal.pending_approvals(), 0);
    Ok(())
}

#[test]
fn fused_commit_failures_replay_a_complete_old_or_new_root() -> Result<()> {
    let mut outcomes = [false; 2];
    for event in 1..=12 {
        for action in [FaultAction::FailBefore, FaultAction::FailAfter] {
            let dir = tempfile::tempdir()?;
            let (store, mut index) = seed(dir.path(), Limits::default())?;
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection { event, action }))?;
            tx.abort()?;
            let result = update(&mut index);
            drop((index, store));
            let (_store, index) = open(dir.path(), Limits::default())?;
            match visible(&index)? {
                [7, 9, 11] => {
                    assert!(result.is_err());
                    assert_eq!(index.journal.pending_approvals(), 2);
                    outcomes[0] = true;
                }
                [17, 0, 11] => {
                    assert_eq!(index.journal.pending_approvals(), 0);
                    outcomes[1] |= result.is_err();
                }
                other => panic!("partially published update: {other:?}"),
            }
        }
    }
    assert_eq!(outcomes, [true, true]);
    Ok(())
}
