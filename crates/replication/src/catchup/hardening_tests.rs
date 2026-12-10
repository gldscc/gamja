//! Deterministic regression tests for catch-up truncation ordering and zero-copy frame decode.

use super::{CatchupLog, retention::MIN_CATCHUP_BYTES};
use crate::test_support::{create_store, dummy_batch, grp_id, rep_id};
use bytes::Bytes;
use contracts::replication::{AuthorityTerm, ReplicatedBatch, ReplicatedEntry};
use model::{ChunkId, Error, Result};
use std::{collections::BTreeMap, fs, path::Path, sync::Arc};
use volume::{Limits, Store};

const PAYLOAD: usize = 20 * 1024;

fn single(order: u64) -> ReplicatedBatch {
    dummy_batch(
        grp_id(7),
        1,
        order,
        u64::from(order > 1),
        Bytes::from(vec![(order & 0xff) as u8; PAYLOAD]),
    )
}

fn multi(first_order: u64, last_order: u64, payload_bytes: usize) -> ReplicatedBatch {
    let entries = (first_order..=last_order)
        .map(|order| {
            let payload = Bytes::from(vec![(order & 0xff) as u8 ^ 0x5a; payload_bytes]);
            ReplicatedEntry {
                shard_id: 0,
                order,
                epoch: 1,
                origin_incarnation: [1; 16],
                origin_sequence: order,
                mutation: b"BLK1multi".to_vec(),
                payload_hash: ChunkId::from_bytes(&payload),
                payload,
            }
        })
        .collect();
    ReplicatedBatch {
        group: grp_id(7),
        term: AuthorityTerm(1),
        leader: rep_id(1),
        prev_order: first_order - 1,
        prev_term: AuthorityTerm(u64::from(first_order > 1)),
        entry_term: AuthorityTerm(1),
        leader_commit: last_order,
        entries,
    }
}

/// Segment file name -> on-disk length.
fn disk_files(dir: &Path) -> Result<BTreeMap<String, u64>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(".clog")
        {
            files.insert(name.to_owned(), entry.metadata()?.len());
        }
    }
    Ok(files)
}

/// Everything a rejected or failed truncation must leave observable and consistent.
#[derive(Debug, PartialEq)]
struct LogView {
    earliest: u64,
    last: u64,
    total_bytes: u64,
    retained: Vec<Option<ReplicatedBatch>>,
    fetched: Vec<(u64, u64)>,
}

fn view(log: &CatchupLog, max_order: u64) -> Result<LogView> {
    let retained = (1..=max_order)
        .map(|order| log.get_batch(order))
        .collect::<Result<Vec<_>>>()?;
    let mut fetched = Vec::new();
    let mut cursor = 0;
    loop {
        let slice = log.fetch(cursor, 1, usize::MAX)?;
        for batch in &slice.batches {
            fetched.push((batch.first_order(), batch.last_order()));
            cursor = batch.last_order();
        }
        if !slice.has_more || slice.batches.is_empty() {
            break;
        }
    }
    Ok(LogView {
        earliest: log.earliest_retained_order(),
        last: log.last_order(),
        total_bytes: log.total_bytes(),
        retained,
        fetched,
    })
}

fn disk_bytes(files: &BTreeMap<String, u64>) -> u64 {
    files.values().sum()
}

/// Segments: A = [1, 2..=4] (multi-entry frame), B = [5, 6], C = [7].
fn three_segment_log(dir: &Path) -> Result<(Arc<Store>, CatchupLog)> {
    let store = create_store(dir, "store.img", 64 << 20, Limits::default())?;
    let log = CatchupLog::open(dir.join("clog"), store.clone(), MIN_CATCHUP_BYTES)?;
    log.append_with_commit_floor(&single(1), 1)?;
    log.append_with_commit_floor(&multi(2, 4, 6 * 1024), 1)?;
    for order in 5..=7 {
        log.append_with_commit_floor(&single(order), 1)?;
    }
    let files = disk_files(&dir.join("clog"))?;
    assert_eq!(
        files.keys().cloned().collect::<Vec<_>>(),
        [
            "seg-00000000000000000001.clog",
            "seg-00000000000000000005.clog",
            "seg-00000000000000000007.clog"
        ]
        .map(str::to_owned)
        .to_vec(),
        "fixture must span three segments"
    );
    Ok((store, log))
}

#[test]
fn inside_frame_cut_across_segments_preserves_index_and_disk() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;
    let before = view(&log, 7)?;
    let files_before = disk_files(&clog)?;
    assert_eq!(before.total_bytes, disk_bytes(&files_before));

    // Order 3 sits inside the multi-entry frame [2..=4] of the oldest segment, while two
    // newer segments would otherwise be unlinked first.
    assert!(matches!(log.truncate_from(3, 1), Err(Error::Conflict(_))));
    assert_eq!(view(&log, 7)?, before);
    assert_eq!(disk_files(&clog)?, files_before);
    assert_eq!(log.pending_delete_count(), 0);

    drop(log);
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, before);
    Ok(())
}

#[test]
fn tail_set_len_failure_keeps_tail_index_and_replays() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;
    let tail_before = disk_files(&clog)?["seg-00000000000000000005.clog"];

    log.inject_next_tail_truncation_failure(false);
    assert!(matches!(log.truncate_from(6, 1), Err(Error::Io(_))));
    // Segment C is durably unlinked and left the index; the tail file and its index are intact.
    let files = disk_files(&clog)?;
    assert_eq!(files.len(), 2);
    assert_eq!(files["seg-00000000000000000005.clog"], tail_before);
    assert_eq!(log.last_order(), 6);
    assert_eq!(log.get_batch(6)?, Some(single(6)));
    assert_eq!(log.get_batch(7)?, None);
    assert_eq!(log.total_bytes(), disk_bytes(&files));
    assert_eq!(log.pending_delete_count(), 0);

    let reopened = CatchupLog::open(clog.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    drop(reopened);

    // Replaying the same truncation completes it.
    log.truncate_from(6, 1)?;
    assert_eq!(log.last_order(), 5);
    assert_eq!(log.total_bytes(), disk_bytes(&disk_files(&clog)?));
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    Ok(())
}

#[test]
fn tail_sync_failure_publishes_cut_with_visible_file_and_replays() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;

    log.inject_next_tail_truncation_failure(true);
    assert!(matches!(log.truncate_from(6, 1), Err(Error::Io(_))));
    // `set_len` already shrank the file, so the index must not advertise the cut frame.
    let files = disk_files(&clog)?;
    assert_eq!(log.last_order(), 5);
    assert_eq!(log.get_batch(6)?, None);
    assert_eq!(log.get_batch(5)?, Some(single(5)));
    assert_eq!(log.total_bytes(), disk_bytes(&files));

    // The replay is idempotent, and a replacement entry appends after the durable cut.
    log.truncate_from(6, 1)?;
    let mut replacement = single(6);
    replacement.term = AuthorityTerm(2);
    replacement.entry_term = AuthorityTerm(2);
    log.append_with_commit_floor(&replacement, 1)?;
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(reopened.last_cursor(), Some((6, AuthorityTerm(2))));
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    Ok(())
}

#[test]
fn replayed_truncate_flushes_pending_tail_sync_before_noop_return() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;

    log.inject_next_tail_truncation_failure(true);
    assert!(matches!(log.truncate_from(6, 1), Err(Error::Io(_))));
    assert_eq!(log.last_order(), 5);
    let syncs_after_failure = log.sync_count();

    // The index already excludes `from_order`, yet the replay must still run the deferred
    // tail `sync_all`: a second injected failure surfaces instead of a silent `Ok(())`.
    log.inject_next_tail_truncation_failure(true);
    assert!(matches!(log.truncate_from(6, 1), Err(Error::Io(_))));
    assert_eq!(log.sync_count(), syncs_after_failure);

    log.truncate_from(6, 1)?;
    assert_eq!(log.sync_count(), syncs_after_failure + 1);
    // Once durable, further replays have nothing left to sync.
    log.truncate_from(6, 1)?;
    assert_eq!(log.sync_count(), syncs_after_failure + 1);
    assert_eq!(log.total_bytes(), disk_bytes(&disk_files(&clog)?));
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    Ok(())
}

#[test]
fn replayed_whole_segment_truncate_flushes_pending_dir_sync() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;

    // `from_order = 7` drops segment C whole, with no tail cut.
    log.inject_next_dir_sync_failures(1);
    assert!(matches!(log.truncate_from(7, 1), Err(Error::Io(_))));
    assert_eq!(log.last_order(), 6);
    assert_eq!(log.pending_delete_count(), 1);
    let (_, dir_syncs_after_failure) = log.retention_fault_attempts();

    log.inject_next_dir_sync_failures(1);
    assert!(matches!(log.truncate_from(7, 1), Err(Error::Io(_))));
    assert_eq!(log.pending_delete_count(), 1);
    assert_eq!(
        log.retention_fault_attempts().1,
        dir_syncs_after_failure + 1
    );

    log.truncate_from(7, 1)?;
    assert_eq!(log.pending_delete_count(), 0);
    assert_eq!(
        log.retention_fault_attempts().1,
        dir_syncs_after_failure + 2
    );
    log.truncate_from(7, 1)?;
    assert_eq!(
        log.retention_fault_attempts().1,
        dir_syncs_after_failure + 2
    );
    let files = disk_files(&clog)?;
    assert_eq!(files.len(), 2);
    assert_eq!(log.total_bytes(), disk_bytes(&files));
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    Ok(())
}

#[test]
fn dir_sync_failure_stops_before_the_tail_is_cut() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clog = dir.path().join("clog");
    let (store, log) = three_segment_log(dir.path())?;
    let tail_before = disk_files(&clog)?["seg-00000000000000000005.clog"];

    log.inject_next_dir_sync_failures(1);
    assert!(matches!(log.truncate_from(6, 1), Err(Error::Io(_))));
    // The unlinked newer segment is not yet durable, so the tail must remain uncut.
    assert_eq!(
        disk_files(&clog)?["seg-00000000000000000005.clog"],
        tail_before
    );
    assert_eq!(log.last_order(), 6);
    assert_eq!(log.pending_delete_count(), 1);

    log.truncate_from(6, 1)?;
    assert_eq!(log.last_order(), 5);
    assert_eq!(log.pending_delete_count(), 0);
    let files = disk_files(&clog)?;
    assert_eq!(log.total_bytes(), disk_bytes(&files));
    let reopened = CatchupLog::open(clog, store, MIN_CATCHUP_BYTES)?;
    assert_eq!(view(&reopened, 7)?, view(&log, 7)?);
    Ok(())
}

#[test]
fn verified_frame_decodes_zero_copy_and_leases_backing_for_its_lifetime() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "store.img", 64 << 20, Limits::default())?;
    let clog = dir.path().join("clog");
    let log = CatchupLog::open(clog.clone(), store.clone(), MIN_CATCHUP_BYTES)?;
    let original = multi(1, 4, 4 * 1024);
    log.append(&original)?;
    let body_len = disk_bytes(&disk_files(&clog)?) as usize - super::FRAME_HEADER_BYTES;

    let baseline = store.budget_stats().used_bytes;
    let fetched = log.get_batch(2)?.expect("archived batch");
    // Byte-identical payloads, all sliced out of one verified frame body.
    assert_eq!(fetched, original);
    let start = fetched
        .entries
        .iter()
        .map(|e| e.payload.as_ptr() as usize)
        .min()
        .unwrap_or(0);
    let end = fetched
        .entries
        .iter()
        .map(|e| e.payload.as_ptr() as usize + e.payload.len())
        .max()
        .unwrap_or(0);
    assert!(end - start <= body_len, "payloads must share one backing");
    // The admitted lease covers the shared backing until the last payload slice drops.
    assert_eq!(store.budget_stats().used_bytes, baseline + body_len);
    let kept = fetched.entries[3].payload.clone();
    drop(fetched);
    assert_eq!(store.budget_stats().used_bytes, baseline + body_len);
    drop(kept);
    assert_eq!(store.budget_stats().used_bytes, baseline);

    // Verification still precedes decode: a flipped payload byte fails closed.
    let path = clog.join("seg-00000000000000000001.clog");
    let mut raw = model::fs::read_bounded(&path, 1 << 20)?;
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    model::fs::atomic_write(&path, &raw, None)?;
    assert!(matches!(log.get_batch(2), Err(Error::Corruption(_))));
    assert_eq!(store.budget_stats().used_bytes, baseline);
    Ok(())
}
