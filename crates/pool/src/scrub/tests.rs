use super::*;
use crate::{
    Pool,
    test_support::{
        create_image, grp_id, pattern_bytes,
        replication::{ShardCluster, flip_bit_on_disk},
        seg_id,
    },
};
use contracts::replication::ErasureScheme;
use model::{DatasetId, ObjectCondition};
use replication::{ErasureReader, ReplState, SegmentSealer};
use std::collections::BTreeSet;
use volume::extent::{EXTENT_REF_PREFIX, ExtentRef};

fn run_repair(
    nodes: u8,
    scheme: ErasureScheme,
    grp_n: u8,
    payload_len: usize,
    victim_idx: usize,
    offset: u64,
    with_extents: bool,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub.img",
        128 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    if with_extents {
        pool.user_objects().put_object_bytes(
            DatasetId(1),
            "scrub-blob",
            b"verified-blob-payload",
            ObjectCondition::Missing,
            &[],
        )?;
        let mut ext_key = EXTENT_REF_PREFIX.to_vec();
        ext_key.extend_from_slice(b"vec/1/0");
        let ext_payload = vec![0x3Cu8; 8192];
        store.transaction(|tx| {
            let addr = tx.append_bytes(&ext_payload)?;
            tx.put(
                &ext_key,
                &ExtentRef {
                    address: addr,
                    byte_len: ext_payload.len() as u32,
                    flags: 1,
                }
                .encode(),
            )
        })?;
        pool.checkpoint()?;
    }

    let cluster = ShardCluster::open(dir.path(), &store, nodes, 3)?;
    let repl_state = ReplState::new(store.clone());
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let payload = pattern_bytes(payload_len, grp_n as u64);
    let manifest = cluster.seal(
        &sealer,
        grp_id(grp_n),
        seg_id(grp_n),
        scheme,
        &payload,
        &repl_state,
        &BTreeSet::new(),
    )?;

    let victim = &manifest.shards[victim_idx];
    flip_bit_on_disk(
        &cluster.raw_stores[&victim.replica].shard_path(contracts::replication::ShardKey {
            segment: manifest.segment,
            shard_index: victim.shard_index,
        }),
        offset,
    )?;

    let scrubber = BitRotScrubber::new(store.clone())?;
    if with_extents {
        let ext_report = scrubber.scrub_extents()?;
        assert!(ext_report.extents_checked >= 2 && ext_report.corruptions_detected == 0);
        assert!(
            ext_report.events.iter().any(
                |e| e.event_type == "scrub.pass_completed" && e.severity == EventSeverity::Info
            )
        );
    }

    let report = scrubber.scrub_tier2_stripes(&repl_state, &cluster.stores)?;
    assert_eq!(
        (
            report.shards_checked,
            report.corruptions_detected,
            report.corruptions_repaired
        ),
        (nodes as u64, 1, 1)
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| e.event_type == "scrub.corruption_repaired"
                && e.severity == EventSeverity::Warning
                && e.validate().is_ok())
    );
    if with_extents {
        assert!(
            report
                .events
                .iter()
                .any(|e| e.event_type == "scrub.pass_completed"
                    && e.severity == EventSeverity::Info
                    && e.validate().is_ok())
        );
    }

    let (reconstructed, read_report) =
        ErasureReader::new(store, cluster.stores).read_segment_to_vec(&manifest)?;
    assert_eq!(reconstructed, payload);
    assert!(!read_report.degraded && read_report.corrupted_shards.is_empty());
    Ok(())
}

#[test]
fn bitrot_scrubber_detects_and_repairs_silent_rs42_shard_corruption_and_scrubs_extents()
-> Result<()> {
    run_repair(6, ErasureScheme::RS_4_2, 1, 260 * 1024, 1, 128, true)
}

#[test]
fn bitrot_scrubber_repairs_lrc_12_2_2_silent_shard_corruption() -> Result<()> {
    run_repair(16, ErasureScheme::LRC_12_2_2, 2, 780 * 1024, 3, 512, false)
}

#[test]
fn bitrot_scrubber_and_worm_store_accept_arc_pool_via_storage_access_port() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Arc::new(Pool::create_image(
        dir.path().join("port-pool.img"),
        64 << 20,
        volume::Limits::default(),
    )?);
    let scrubber = BitRotScrubber::new(Arc::clone(&pool))?;
    let report = scrubber.scrub_extents()?;
    assert_eq!(report.corruptions_detected, 0);

    let worm = crate::WormLockStore::new(Arc::clone(&pool));
    assert!(worm.list_worm_locks()?.is_empty());

    let ring = Arc::new(crate::TelemetryRingBuffer::open(dir.path().join("ring"))?);
    let rollups = crate::TelemetryRollupStore::new(Arc::clone(&pool), ring);
    rollups.record_sample(crate::TelemetrySample::point("port_metric", 60_000, 7))?;
    assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
    Ok(())
}
