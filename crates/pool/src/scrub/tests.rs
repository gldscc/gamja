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

#[test]
fn bitrot_scrubber_respects_live_dynamic_iops_limit_on_next_tick() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-dynamic.img",
        64 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    // Commit 6 distinct physical extents so partial ticks are directly observable.
    for idx in 0..6u8 {
        let mut ext_key = EXTENT_REF_PREFIX.to_vec();
        ext_key.extend_from_slice(format!("dyn/{idx}").as_bytes());
        let ext_payload = vec![0x40u8 + idx; 4096];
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
    }
    pool.checkpoint()?;

    let dynamic_limit = Arc::new(AtomicU32::new(0));
    let scrubber = BitRotScrubber::with_config(
        store,
        ScrubConfig {
            max_extents_per_tick: 10,
            ..ScrubConfig::default()
        },
    )?
    .with_dynamic_iops_limit(Arc::clone(&dynamic_limit));

    // Default 0 falls back to static `config.max_extents_per_tick`.
    assert_eq!(scrubber.effective_max_extents_per_tick(), 10);

    // Override to 2 extents/tick: next tick checks exactly 2 extents and does not complete pass.
    dynamic_limit.store(2, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 2);
    let tick1 = scrubber.scrub_once(None, None)?;
    assert_eq!(tick1.extents_checked, 2);
    assert!(
        !tick1
            .events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed")
    );

    // Tighten live to 1 extent/tick: immediately honored on the very next tick.
    dynamic_limit.store(1, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 1);
    let tick2 = scrubber.scrub_once(None, None)?;
    assert_eq!(tick2.extents_checked, 1);

    // Values above 4096 clamp to 4096.
    dynamic_limit.store(99_999, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 4096);

    // Resetting back to 0 restores static limit (10) and finishes the remaining 3 extents.
    dynamic_limit.store(0, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 10);
    let tick3 = scrubber.scrub_once(None, None)?;
    assert_eq!(tick3.extents_checked, 3);
    assert!(
        tick3
            .events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed")
    );
    Ok(())
}

#[test]
fn typed_scrub_finding_preserves_external_json_schema_and_roundtrips() -> Result<()> {
    let cases = [
        (
            ScrubFinding::ExtentCorruption {
                device: 1,
                segment: 2,
                generation: 3,
                offset: 4096,
                bytes: 8192,
                detail: "crc mismatch".into(),
            },
            "scrub.corruption_detected",
            EventSeverity::Warning,
            "extent:1:2:4096",
            r#"{"bytes":8192,"detail":"crc mismatch","device":1,"generation":3,"offset":4096,"segment":2}"#,
        ),
        (
            ScrubFinding::LocatorCorruption {
                dataset: 9,
                handle: 42,
                hash: "aa".repeat(32),
                detail: "digest mismatch".into(),
            },
            "scrub.corruption_detected",
            EventSeverity::Warning,
            "locator:9:42",
            &format!(
                r#"{{"dataset":9,"detail":"digest mismatch","handle":42,"hash":"{}"}}"#,
                "aa".repeat(32)
            ),
        ),
        (
            ScrubFinding::Tier2ShardRepaired {
                segment: "bb".repeat(16),
                shard_index: 3,
                replica: "cc".repeat(16),
                node: "node-03".into(),
                digest: "dd".repeat(32),
                shard_bytes: 65536,
            },
            "scrub.corruption_repaired",
            EventSeverity::Warning,
            &format!("{}:3", "bb".repeat(16)),
            &format!(
                r#"{{"digest":"{}","node":"node-03","replica":"{}","segment":"{}","shard_bytes":65536,"shard_index":3}}"#,
                "dd".repeat(32),
                "cc".repeat(16),
                "bb".repeat(16)
            ),
        ),
        (
            ScrubFinding::PassCompleted(ScrubPassSummary::Extents {
                extents_checked: 12,
                corruptions_detected: 1,
            }),
            "scrub.pass_completed",
            EventSeverity::Info,
            "local-extents",
            r#"{"corruptions_detected":1,"extents_checked":12,"scope":"extents"}"#,
        ),
        (
            ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: 16,
                corruptions_detected: 2,
                corruptions_repaired: 2,
            }),
            "scrub.pass_completed",
            EventSeverity::Info,
            "tier2-stripes",
            r#"{"corruptions_detected":2,"corruptions_repaired":2,"scope":"tier2_stripes","shards_checked":16}"#,
        ),
    ];

    for (finding, exp_type, exp_sev, exp_subj, exp_json) in cases {
        assert_eq!(finding.event_type(), exp_type);
        assert_eq!(finding.severity(), exp_sev);
        assert_eq!(finding.subject(), exp_subj);
        let value = finding.to_json_value()?;
        let expected: serde_json::Value = serde_json::from_str(exp_json).unwrap();
        assert_eq!(value, expected);
        let decoded: ScrubFinding = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, finding);
    }
    Ok(())
}
