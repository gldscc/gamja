use super::*;
use crate::Pool;
use crate::replication::{ReplState, SegmentSealer, test_support::ShardCluster};
use crate::test_support::{create_image, grp_id, pattern_bytes, seg_id};
use contracts::replication::STRIPE_CHUNK_BYTES;
use std::fs::OpenOptions;
use volume::Limits;

#[test]
fn borrowed_erasure_reader_reuses_scratch_buffers_across_stripes_and_shards() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(dir.path(), "reader.img", 64 << 20, Limits::default())?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let cluster = ShardCluster::open(dir.path(), &pool.raw_store(), 3, 0)?;
    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;

    let (payload_a, payload_b) = (pattern_bytes(150 * 1024, 1), pattern_bytes(150 * 1024, 3));
    let manifest_a = cluster.seal(
        &sealer,
        grp_id(1),
        seg_id(1),
        ErasureScheme::RS_2_1,
        &payload_a,
        &repl_state,
        &BTreeSet::new(),
    )?;
    let manifest_b = cluster.seal(
        &sealer,
        grp_id(1),
        seg_id(2),
        ErasureScheme::RS_2_1,
        &payload_b,
        &repl_state,
        &BTreeSet::new(),
    )?;

    let reader = ErasureReader::borrowed(pool.raw_store(), &cluster.stores);
    for m in [&manifest_a, &manifest_b] {
        cluster.stores[&m.shards[0].replica].delete_shard(ShardKey {
            segment: m.segment,
            shard_index: 0,
        })?;
    }

    let mut out_a = Vec::new();
    assert!(reader.read_segment(&manifest_a, &mut out_a)?.degraded);
    assert_eq!(out_a, payload_a);

    let ptrs = || -> Vec<(usize, usize)> {
        let g = reader.scratch.lock().unwrap();
        g.shard_bufs
            .iter()
            .map(|b| (b.as_ptr() as usize, b.capacity()))
            .collect()
    };
    let first_ptrs = ptrs();
    assert_eq!(first_ptrs.len(), 3);
    assert!(first_ptrs.iter().all(|&(_, cap)| cap >= STRIPE_CHUNK_BYTES));

    let mut out_b = Vec::new();
    assert!(reader.read_segment(&manifest_b, &mut out_b)?.degraded);
    assert_eq!(out_b, payload_b);
    assert_eq!(ptrs(), first_ptrs);
    Ok(())
}

#[test]
fn read_range_direct_fetches_exact_subrange_and_recovers_via_lrc_local_xor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(dir.path(), "direct-range.img", 64 << 20, Limits::default())?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let scheme = ErasureScheme::Lrc {
        data_shards: 4,
        local_parities: 2,
        global_parities: 1,
    };
    let cluster = ShardCluster::open(
        dir.path(),
        &pool.raw_store(),
        scheme.total_shards() as u8,
        0,
    )?;
    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let payload = pattern_bytes(256 * 1024, 7);
    let manifest = cluster.seal(
        &sealer,
        grp_id(2),
        seg_id(7),
        scheme,
        &payload,
        &repl_state,
        &BTreeSet::new(),
    )?;

    let (offset, length) = (manifest.shard_bytes - 512, 1536u64);
    let expected_slice = &payload[offset as usize..(offset + length) as usize];
    let expected_digest = *blake3::hash(expected_slice).as_bytes();
    let reader = ErasureReader::borrowed(pool.raw_store(), &cluster.stores);

    let mut out = Vec::new();
    let healthy =
        reader.read_range_direct(&manifest, offset, length, Some(expected_digest), &mut out)?;
    assert_eq!(out, expected_slice);
    assert!(
        !healthy.degraded
            && healthy.range_bytes_fetched == length
            && healthy.shards_read == vec![0, 1]
    );

    let mut bad_digest = expected_digest;
    bad_digest[0] ^= 0xFF;
    let mut bad_out = Vec::new();
    assert!(matches!(
        reader.read_range_direct(&manifest, offset, length, Some(bad_digest), &mut bad_out),
        Err(Error::Corruption(_))
    ));
    assert!(bad_out.is_empty());

    let key0 = ShardKey {
        segment: manifest.segment,
        shard_index: 0,
    };
    let path0 = cluster.raw_stores[&manifest.shards[0].replica].shard_path(key0);
    {
        use std::io::{Seek, SeekFrom};
        let mut f = OpenOptions::new().read(true).write(true).open(&path0)?;
        f.seek(SeekFrom::Start(4096 + manifest.shard_bytes - 128))?;
        f.write_all(&[0xAA; 16])?;
        f.sync_all()?;
    }
    let mut rep_bitrot = Vec::new();
    let br = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut rep_bitrot,
    )?;
    assert_eq!(rep_bitrot, expected_slice);
    assert!(br.degraded && br.local_lrc_repair && br.corrupted_shards == vec![0]);

    cluster.stores[&manifest.shards[0].replica].delete_shard(key0)?;
    let mut rep_missing = Vec::new();
    let mr = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut rep_missing,
    )?;
    assert_eq!(rep_missing, expected_slice);
    assert!(mr.degraded && mr.local_lrc_repair && mr.missing_shards == vec![0]);
    Ok(())
}
