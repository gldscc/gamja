use super::*;
use model::BandwidthBucket as TokenBucket;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[test]
fn adaptive_threshold_tiers_and_bandwidth_scaling_match_pressure_bands() {
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(0),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(74),
        AdaptiveThresholdTier::Normal
    );
    assert_eq!(AdaptiveThresholdTier::Normal.live_ratio_threshold_pct(), 50);
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(75),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(84),
        AdaptiveThresholdTier::Elevated
    );
    assert_eq!(
        AdaptiveThresholdTier::Elevated.live_ratio_threshold_pct(),
        70
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(85),
        AdaptiveThresholdTier::High
    );
    assert_eq!(
        AdaptiveThresholdTier::for_disk_usage_pct(100),
        AdaptiveThresholdTier::High
    );
    assert_eq!(AdaptiveThresholdTier::High.live_ratio_threshold_pct(), 85);

    // Normal uses lower background rate than Elevated/High while still throttled.
    let max_bw = 64 * 1024 * 1024;
    let normal_bw = AdaptiveThresholdTier::Normal.effective_bandwidth_bytes_per_sec(max_bw);
    let elevated_bw = AdaptiveThresholdTier::Elevated.effective_bandwidth_bytes_per_sec(max_bw);
    let high_bw = AdaptiveThresholdTier::High.effective_bandwidth_bytes_per_sec(max_bw);
    assert!(normal_bw < elevated_bw && elevated_bw < high_bw);
    assert_eq!(high_bw, max_bw);
}

#[test]
fn token_bucket_enforces_bandwidth_ceiling_and_respects_stop() -> Result<()> {
    let stop = AtomicBool::new(false);
    // 1 MiB/s rate with 64 KiB burst: consuming 192 KiB (burst + 128 KiB) must sleep >= 80ms.
    let mut bucket = TokenBucket::new(1024 * 1024, 64 * 1024);
    let deadline = Instant::now() + Duration::from_secs(5);
    let burst_sleep = bucket.acquire(64 * 1024, deadline, &stop)?;
    assert_eq!(burst_sleep, Duration::ZERO);
    let throttled_sleep = bucket.acquire(128 * 1024, deadline, &stop)?;
    assert!(
        throttled_sleep >= Duration::from_millis(80),
        "expected throttle sleep >= 80ms for 128 KiB @ 1 MiB/s, got {throttled_sleep:?}"
    );

    stop.store(true, Ordering::Release);
    assert!(matches!(
        bucket.acquire(4096, deadline, &stop),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(())
}

#[test]
fn online_gc_prunes_multi_batch_partial_manifests_without_leaking_blocks_or_extents() -> Result<()>
{
    use crate::{Pool, blob::keys as blob_keys};
    use contracts::slab::Codec;
    use model::{DatasetId, OperationId};
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("sf34-partial-manifest.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pool = Pool::create_image(&img, 128 << 20, limits)?;
    let blob = pool.blob();
    let ds = DatasetId(1);

    // Stage and commit a dead 12-block manifest (> max_write_operations / 2 = 10) directly
    // so `retire_dead_stage_batch` must split deletion across multiple micro-batches.
    let mut synthetic_ptrs = Vec::new();
    for i in 0..192u16 {
        let mut data = vec![((i % 250) + 1) as u8; 512];
        data[..2].copy_from_slice(&i.to_le_bytes());
        let ptr = blob.slab().put(&data)?;
        assert_ne!(ptr.codec, Codec::Zero);
        synthetic_ptrs.push(ptr);
    }
    let op = OperationId(99_001);
    let stage = crate::blob::format::Stage {
        kind: crate::blob::format::StageKind::Committed,
        merkle_digest: false,
        epoch: 1,
        logical: (synthetic_ptrs.len() * 512) as u64,
        chunks: synthetic_ptrs.len() as u64,
        hash: model::ChunkId([0x55; 32]),
        shared: Some(op.into()),
    };
    pool.raw_store().transaction(|tx| {
        tx.put(&blob_keys::stage(ds, op), &stage.encode())?;
        tx.put(
            &blob_keys::shared_manifest(ds, op.into()),
            &crate::blob::format::SharedManifest::from_stage(&stage).encode(),
        )
    })?;
    let mut offset = 0u64;
    for slice in synthetic_ptrs.chunks(crate::blob::format::MAX_BLOCK_CHUNKS) {
        pool.raw_store().transaction(|tx| {
            let gen_num = tx.generation();
            let encoded = crate::blob::format::Block::encode_extents(gen_num, slice)?;
            tx.put(&blob_keys::manifest(ds, op, offset), &encoded)
        })?;
        offset += slice.iter().map(|p| u64::from(p.raw_len)).sum::<u64>();
    }

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);

    // Every dead manifest block and shared manifest header must be gone (0 orphan leaks!).
    let snap_after = pool.raw_store().snapshot()?;
    let m_prefix = blob_keys::kind_prefix(blob_keys::MANIFEST);
    let scan_m = snap_after.scan_prefix(&m_prefix, None, 16)?;
    assert!(
        scan_m.entries.is_empty(),
        "expected 0 leaked ManifestBlock rows after multi-batch prune, found {}",
        scan_m.entries.len()
    );
    let s_prefix = blob_keys::kind_prefix(blob_keys::SHARED_MANIFEST);
    let scan_s = snap_after.scan_prefix(&s_prefix, None, 16)?;
    assert!(
        scan_s.entries.is_empty(),
        "expected 0 leaked SharedManifest rows"
    );
    assert_eq!(blob.stats()?.unique_chunks, 0);
    Ok(())
}

#[test]
fn online_gc_recovers_persisted_durable_release_intents_on_next_cycle() -> Result<()> {
    use crate::Pool;
    use volume::Limits;

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("p2-gc-release-intents.img");
    let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
    let blob = pool.blob();
    let ptr = blob.slab().put(&vec![0xCDu8; 8 * 1024])?;
    let (intent_key, intent_val) = contracts::slab::release_intent::build_release_intent_entry(
        b"pool-gc-prune",
        b"interrupted-manifest-block",
        &[ptr],
    )?
    .expect("live extent produces release intent");
    pool.raw_store().commit_kv_ops(
        &[volume::KvOp::Put(&intent_key, &intent_val)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    // Running an online GC cycle must replay the persisted release intent via
    // `release_idempotent_batch` and delete the intent key with 0 residual intents.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let report = engine.run_once(contracts::agent::OnlineGcRequest {
        dry_run: false,
        mark_timeout_ms: 10_000,
    })?;
    assert!(report.ran);
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(
                contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                None,
                16,
            )?
            .entries
            .is_empty(),
        "0 leftover durable release intent keys after GC recovery"
    );
    Ok(())
}
