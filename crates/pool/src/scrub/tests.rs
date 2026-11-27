use super::*;
use crate::{
    Pool,
    replication::{ErasureReader, LocalShardStore, ReplState, SealRequest, SegmentSealer},
};
use contracts::replication::{ErasureScheme, ReplicaGroupId, SegmentId};
use model::{DatasetId, ObjectCondition};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
use volume::extent::{EXTENT_REF_PREFIX, ExtentRef};

fn rep(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn grp(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn seg(n: u8) -> SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    SegmentId(b)
}

fn target(idx: u8) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep(idx),
        pool: format!("{idx:032x}"),
        node: format!("node-{idx:02}"),
        zone: None,
        rack: Some(format!("rack-{}", idx % 3)),
        backing_devices: vec![format!("nvme-{idx:02}")],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::Nvme,
        tier_role: TierRole::Hot,
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

fn flip_payload_byte(path: &Path, payload_offset: u64) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    let mut b = [0u8; 1];
    file.read_exact(&mut b)?;
    b[0] ^= 0x5A;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    file.write_all(&b)?;
    file.sync_data()?;
    Ok(())
}

#[test]
fn bitrot_scrubber_detects_and_repairs_silent_rs42_shard_corruption_and_scrubs_extents()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("scrub.img");
    let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default())?;
    let store = pool.raw_store();

    // Populate both a Blob locator and a `\x82ext/` extent to exercise `scrub_extents`.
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
        let ext = ExtentRef {
            address: addr,
            byte_len: ext_payload.len() as u32,
            flags: 1,
        };
        tx.put(&ext_key, &ext.encode())
    })?;
    pool.checkpoint()?;

    // Seal an RS(4,2) segment across 6 LocalShardStores.
    let mut targets = Vec::new();
    let mut local_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=6u8 {
        targets.push(target(idx));
        let local = Arc::new(LocalShardStore::open(
            rep(idx),
            dir.path().join(format!("shards-{idx}")),
            store.clone(),
        )?);
        local_stores.insert(rep(idx), local.clone());
        shard_stores.insert(rep(idx), local);
    }

    let repl_state = ReplState::new(store.clone());
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let payload: Vec<u8> = (0..(260 * 1024))
        .map(|i| ((i * 17) ^ (i >> 5)) as u8)
        .collect();
    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: grp(1),
            segment: seg(1),
            scheme: ErasureScheme::RS_4_2,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;

    // Inject silent bit-rot into shard 1's on-disk payload file.
    let victim = &manifest.shards[1];
    let victim_path = local_stores[&victim.replica].shard_path(contracts::replication::ShardKey {
        segment: manifest.segment,
        shard_index: victim.shard_index,
    });
    flip_payload_byte(&victim_path, 128)?;

    // Verify local extent scrubbing passes cleanly.
    let scrubber = BitRotScrubber::new(store.clone())?;
    let ext_report = scrubber.scrub_extents()?;
    assert!(ext_report.extents_checked >= 2);
    assert_eq!(ext_report.corruptions_detected, 0);
    assert!(
        ext_report
            .events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed" && e.severity == EventSeverity::Info)
    );

    // Run Tier 2 P2 scrubbing: detects, repairs via ErasureReader::read_shard_repaired,
    // re-writes via put_shard, verifies readback, and emits CloudEvents!
    let report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
    assert_eq!(report.shards_checked, 6);
    assert_eq!(report.corruptions_detected, 1);
    assert_eq!(report.corruptions_repaired, 1);
    assert!(report.events.iter().any(|e| {
        e.event_type == "scrub.corruption_repaired"
            && e.severity == EventSeverity::Warning
            && e.validate().is_ok()
    }));
    assert!(report.events.iter().any(|e| {
        e.event_type == "scrub.pass_completed"
            && e.severity == EventSeverity::Info
            && e.validate().is_ok()
    }));

    // Subsequent ErasureReader::read_segment must succeed cleanly with zero degradation!
    let reader = ErasureReader::new(store, shard_stores);
    let (reconstructed, read_report) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(reconstructed, payload);
    assert!(!read_report.degraded);
    assert!(read_report.corrupted_shards.is_empty());
    Ok(())
}

#[test]
fn bitrot_scrubber_repairs_lrc_12_2_2_silent_shard_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("scrub-lrc.img");
    let pool = Pool::create_image(&img, 128 << 20, volume::Limits::default())?;
    let store = pool.raw_store();

    let mut targets = Vec::new();
    let mut local_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=16u8 {
        targets.push(target(idx));
        let local = Arc::new(LocalShardStore::open(
            rep(idx),
            dir.path().join(format!("lrc-shards-{idx}")),
            store.clone(),
        )?);
        local_stores.insert(rep(idx), local.clone());
        shard_stores.insert(rep(idx), local);
    }

    let repl_state = ReplState::new(store.clone());
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let payload: Vec<u8> = (0..(780 * 1024))
        .map(|i| ((i * 29) ^ (i >> 7)) as u8)
        .collect();
    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: grp(2),
            segment: seg(2),
            scheme: ErasureScheme::LRC_12_2_2,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;

    let victim = &manifest.shards[3];
    let victim_path = local_stores[&victim.replica].shard_path(contracts::replication::ShardKey {
        segment: manifest.segment,
        shard_index: victim.shard_index,
    });
    flip_payload_byte(&victim_path, 512)?;

    let scrubber = BitRotScrubber::new(store.clone())?;
    let report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
    assert_eq!(report.shards_checked, 16);
    assert_eq!(report.corruptions_detected, 1);
    assert_eq!(report.corruptions_repaired, 1);
    assert!(report.events.iter().any(|e| {
        e.event_type == "scrub.corruption_repaired"
            && e.severity == EventSeverity::Warning
            && e.validate().is_ok()
    }));

    let reader = ErasureReader::new(store, shard_stores);
    let mut out = Vec::new();
    let read_report = reader.read_segment(&manifest, &mut out)?;
    assert_eq!(out, payload);
    assert!(!read_report.degraded);
    Ok(())
}
