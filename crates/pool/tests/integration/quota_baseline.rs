//! #1014 P1-1: a store written before per-dataset accounting (no counters, no baseline marker)
//! that still holds uncheckpointed approval records must get its counter baselines from the
//! checkpointed state at Pool open, so replayed records add exactly their own deltas.
use crate::support::{Workers, create_image};
use contracts::{
    files::{FileKind, FileSetAttributes},
    ops::QUOTA_BASELINE_READY_KEY,
    storage::{KvBatchOp, KvDurabilityPort},
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::approval::{Owner, Runtime};
use std::{path::Path, sync::Arc};
use volume::Limits;

const FILES: DatasetId = DatasetId(31);
const BUCKET: DatasetId = DatasetId(32);
const OBJECT_BASE: usize = 400;
const OBJECT_PENDING: usize = 250;

fn open(image: &Path) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving(&[image.to_path_buf()], Limits::default())?.into_runtime())
}

fn drain(runtime: &Runtime) -> Result<()> {
    let limit = runtime.checkpoint_batch_limit();
    while !runtime.pending_status()?.is_empty() {
        runtime.checkpoint(limit)?;
    }
    Ok(())
}

fn expected(file_bytes: usize) -> [(DatasetId, Option<u64>); 2] {
    [
        (BUCKET, Some((OBJECT_BASE + OBJECT_PENDING) as u64)),
        (FILES, Some(file_bytes as u64)),
    ]
}

fn assert_totals(runtime: &Runtime, file_bytes: usize) -> Result<()> {
    for (dataset, total) in expected(file_bytes) {
        assert_eq!(
            runtime.durable_dataset_bytes(dataset)?,
            total,
            "{dataset:?}"
        );
    }
    Ok(())
}

#[test]
fn legacy_store_baseline_is_initialized_before_pending_approval_records_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = create_image(dir.path(), "baseline.img", 32 << 20, Limits::default())?;
    let base_file = vec![2u8; BLOCK_BYTES];
    let pending_file = vec![4u8; BLOCK_BYTES];
    let pending_records;
    {
        let runtime = open(&image)?;
        let workers = Workers::start(&runtime, 2, false);
        let objects = runtime.user_objects();
        objects.put_object_bytes(
            BUCKET,
            "base",
            &[1u8; OBJECT_BASE],
            ObjectCondition::Missing,
            &[],
        )?;
        let files = runtime.filesystem(FILES, true)?;
        let inode = files.create_node(
            files.root(),
            "f",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?;
        files.write(inode, 0, &base_file)?;
        // A second name for the same inode must not be counted twice by the baseline.
        files.link(inode, files.root(), "f-link")?;
        drain(&runtime)?;

        // Outstanding approval records at the legacy cut-over.
        objects.put_object_bytes(
            BUCKET,
            "pending",
            &[3u8; OBJECT_PENDING],
            ObjectCondition::Missing,
            &[],
        )?;
        files.write(inode, base_file.len() as u64, &pending_file)?;
        pending_records = runtime.pending_status()?.total;
        assert!(pending_records >= 1, "the object put must stay pending");

        // Reproduce a pre-accounting store: no counters and no baseline-ready marker.
        for dataset in [BUCKET, FILES] {
            runtime.delete_dataset_quota_counter(dataset)?;
        }
        runtime.commit_replicated_batch(
            BUCKET.0,
            &[KvBatchOp::Delete(QUOTA_BASELINE_READY_KEY)],
            64,
        )?;
        // Without a baseline only the pending delta is visible, and new accounted writes fail
        // closed instead of creating a delta-only counter.
        assert_eq!(
            runtime.durable_dataset_bytes(BUCKET)?,
            Some(OBJECT_PENDING as u64)
        );
        assert!(matches!(
            objects.put_object_bytes(BUCKET, "gated", &[5u8; 10], ObjectCondition::Missing, &[]),
            Err(Error::Corruption(_))
        ));
        drop((files, objects));
        workers.shutdown()?;
    }

    let total_file = base_file.len() + pending_file.len();
    {
        let runtime = open(&image)?;
        let workers = Workers::start(&runtime, 2, false);
        assert_eq!(runtime.pending_status()?.total, pending_records);
        assert_totals(&runtime, total_file)?;
        drain(&runtime)?;
        assert_totals(&runtime, total_file)?;
        workers.shutdown()?;
    }

    // The marker now exists, so a further reopen never re-derives (or double counts) baselines.
    let runtime = open(&image)?;
    let workers = Workers::start(&runtime, 2, false);
    assert_totals(&runtime, total_file)?;
    workers.shutdown()?;
    Ok(())
}

#[test]
fn legacy_baseline_rejects_missing_live_filesystem_tables_without_retirement_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = create_image(dir.path(), "live-corrupt.img", 32 << 20, Limits::default())?;
    {
        let runtime = open(&image)?;
        let workers = Workers::start(&runtime, 2, false);
        let files = runtime.filesystem(FILES, true)?;
        files.create_node(
            files.root(),
            "still-live",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?;
        drop(files);
        // Simulate missing namespace tables without the authoritative retirement fence.
        assert!(runtime.pool().purge_filesystem_dataset_batch(FILES, 64)? > 0);
        assert!(runtime.pool().contains_filesystem(FILES)?);
        runtime.delete_dataset_quota_counter(FILES)?;
        runtime.commit_replicated_batch(
            FILES.0,
            &[KvBatchOp::Delete(QUOTA_BASELINE_READY_KEY)],
            64,
        )?;
        workers.shutdown()?;
    }
    assert!(matches!(open(&image), Err(Error::Corruption(_))));
    Ok(())
}
