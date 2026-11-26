use super::*;
use crate::Pool;
use crate::replication::{LocalShardStore, ReplState, SealRequest, SegmentSealer};
use contracts::replication::ReplicaGroupId;
use placement::replication::{MediaClass, ReplicaTarget, TierRole};
use volume::Limits;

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

fn seg(n: u8) -> contracts::replication::SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    contracts::replication::SegmentId(b)
}

#[test]
fn borrowed_erasure_reader_reuses_scratch_buffers_across_stripes_and_shards() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("reader.img");
    drop(Pool::create_image(&img, 64 << 20, Limits::default())?);
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());

    let mut targets = Vec::new();
    let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=3u8 {
        let id = rep(idx);
        targets.push(ReplicaTarget {
            replica: id,
            pool: format!("{idx:032x}"),
            node: format!("node-{idx}"),
            zone: None,
            rack: None,
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Ssd,
            tier_role: TierRole::Hybrid,
            labels: BTreeMap::new(),
            primary_affinity: 100,
            unhealthy: false,
            draining: false,
        });
        stores.insert(
            id,
            Arc::new(LocalShardStore::open(
                id,
                dir.path().join(format!("shards-{idx}")),
                pool.raw_store(),
            )?),
        );
    }

    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let payload_a: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 3) % 251) as u8).collect();
    let manifest_a = sealer.seal_bytes(
        &payload_a,
        SealRequest {
            group: grp(1),
            segment: seg(1),
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &stores,
            manifests: &repl_state,
        },
    )?;
    let manifest_b = sealer.seal_bytes(
        &payload_b,
        SealRequest {
            group: grp(1),
            segment: seg(2),
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &stores,
            manifests: &repl_state,
        },
    )?;

    // Drop shard 0 from both stripes to force degraded global reconstruction on a borrowed reader.
    let reader = ErasureReader::borrowed(pool.raw_store(), &stores);
    stores[&manifest_a.shards[0].replica].delete_shard(ShardKey {
        segment: manifest_a.segment,
        shard_index: 0,
    })?;
    stores[&manifest_b.shards[0].replica].delete_shard(ShardKey {
        segment: manifest_b.segment,
        shard_index: 0,
    })?;

    let mut out_a = Vec::new();
    let rep_a = reader.read_segment(&manifest_a, &mut out_a)?;
    assert!(rep_a.degraded);
    assert_eq!(out_a, payload_a);

    // Capture allocated buffer pointers and capacities after first stripe repair.
    let first_ptrs: Vec<(usize, usize)> = {
        let guard = reader.scratch.lock().unwrap();
        assert_eq!(guard.shard_bufs.len(), 3);
        guard
            .shard_bufs
            .iter()
            .map(|b| (b.as_ptr() as usize, b.capacity()))
            .collect()
    };
    assert!(first_ptrs.iter().all(|&(_, cap)| cap >= STRIPE_CHUNK_BYTES));

    let mut out_b = Vec::new();
    let rep_b = reader.read_segment(&manifest_b, &mut out_b)?;
    assert!(rep_b.degraded);
    assert_eq!(out_b, payload_b);

    // Second stripe repair must reuse the exact same shard scratch allocations.
    let second_ptrs: Vec<(usize, usize)> = {
        let guard = reader.scratch.lock().unwrap();
        guard
            .shard_bufs
            .iter()
            .map(|b| (b.as_ptr() as usize, b.capacity()))
            .collect()
    };
    assert_eq!(second_ptrs, first_ptrs);
    Ok(())
}

#[test]
fn read_range_direct_fetches_exact_subrange_and_recovers_via_lrc_local_xor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("direct-range.img");
    drop(Pool::create_image(&img, 64 << 20, Limits::default())?);
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());

    let scheme = ErasureScheme::Lrc {
        data_shards: 4,
        local_parities: 2,
        global_parities: 1,
    };
    let mut targets = Vec::new();
    let mut local_stores = BTreeMap::new();
    let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=(scheme.total_shards() as u8) {
        let id = rep(idx);
        targets.push(ReplicaTarget {
            replica: id,
            pool: format!("{idx:032x}"),
            node: format!("node-{idx}"),
            zone: None,
            rack: None,
            backing_devices: vec![format!("hdd-{idx:02}")],
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Hdd,
            tier_role: TierRole::Cold,
            labels: BTreeMap::new(),
            primary_affinity: 100,
            unhealthy: false,
            draining: false,
        });
        let local = Arc::new(LocalShardStore::open(
            id,
            dir.path().join(format!("lrc-shards-{idx}")),
            pool.raw_store(),
        )?);
        local_stores.insert(id, local.clone());
        stores.insert(id, local);
    }

    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 7 + (i >> 8)) % 251) as u8)
        .collect();
    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: grp(2),
            segment: seg(7),
            scheme,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &stores,
            manifests: &repl_state,
        },
    )?;

    // Sub-range straddling data shards 0 and 1, much smaller than full shard_bytes (64 KiB).
    let offset = manifest.shard_bytes - 512;
    let length = 1536u64;
    let expected_slice = &payload[offset as usize..(offset + length) as usize];
    let expected_digest = *blake3::hash(expected_slice).as_bytes();
    let reader = ErasureReader::borrowed(pool.raw_store(), &stores);

    // 1. Healthy direct sub-range read fetches only `length` bytes (`<< shard_bytes`).
    let mut out = Vec::new();
    let healthy =
        reader.read_range_direct(&manifest, offset, length, Some(expected_digest), &mut out)?;
    assert_eq!(out, expected_slice);
    assert!(!healthy.degraded);
    assert_eq!(healthy.range_bytes_fetched, length);
    assert_eq!(healthy.shards_read, vec![0, 1]);

    // 2. Wrong expected_digest fails closed and emits zero bytes to `output`.
    let mut bad_digest = expected_digest;
    bad_digest[0] ^= 0xFF;
    let mut bad_out = Vec::new();
    assert!(matches!(
        reader.read_range_direct(&manifest, offset, length, Some(bad_digest), &mut bad_out),
        Err(Error::Corruption(_))
    ));
    assert!(bad_out.is_empty());

    // 3. Silent bit-rot inside shard 0's sub-range triggers LRC local-group XOR recovery.
    let key0 = ShardKey {
        segment: manifest.segment,
        shard_index: 0,
    };
    let path0 = local_stores[&manifest.shards[0].replica].shard_path(key0);
    {
        use std::io::{Seek, SeekFrom};
        let mut file = OpenOptions::new().read(true).write(true).open(&path0)?;
        file.seek(SeekFrom::Start(4096 + manifest.shard_bytes - 128))?;
        file.write_all(&[0xAA; 16])?;
        file.sync_all()?;
    }
    let mut repaired_bitrot = Vec::new();
    let bitrot_report = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut repaired_bitrot,
    )?;
    assert_eq!(repaired_bitrot, expected_slice);
    assert!(bitrot_report.degraded);
    assert!(bitrot_report.local_lrc_repair);
    assert_eq!(bitrot_report.corrupted_shards, vec![0]);

    // 4. Missing shard 0 also falls back cleanly to LRC local-group XOR recovery.
    stores[&manifest.shards[0].replica].delete_shard(key0)?;
    let mut repaired_missing = Vec::new();
    let missing_report = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut repaired_missing,
    )?;
    assert_eq!(repaired_missing, expected_slice);
    assert!(missing_report.degraded);
    assert!(missing_report.local_lrc_repair);
    assert_eq!(missing_report.missing_shards, vec![0]);
    Ok(())
}
