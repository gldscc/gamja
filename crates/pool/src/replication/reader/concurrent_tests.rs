use super::*;
use crate::Pool;
use crate::replication::{LocalShardStore, ReplState, SealRequest, SegmentSealer};
use crate::test_support::{create_image, grp_id, make_target_ex, pattern_bytes, rep_id, seg_id};
use contracts::replication::ShardMeta;
use placement::replication::{MediaClass, ReplicaTarget, TierRole};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use volume::Limits;

#[derive(Default)]
struct GateState {
    in_flight: usize,
    max_in_flight: usize,
    target_reached: bool,
}

struct ConcurrencyGate {
    state: Mutex<GateState>,
    cv: Condvar,
    expected: usize,
}

impl ConcurrencyGate {
    fn new(expected: usize) -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            cv: Condvar::new(),
            expected,
        }
    }
    fn reset(&self) {
        *self.state.lock().unwrap() = GateState::default();
    }
    fn max_in_flight(&self) -> usize {
        self.state.lock().unwrap().max_in_flight
    }
    fn enter_and_wait(&self) {
        let mut g = self.state.lock().unwrap();
        g.in_flight += 1;
        g.max_in_flight = g.max_in_flight.max(g.in_flight);
        if g.in_flight >= self.expected {
            g.target_reached = true;
            self.cv.notify_all();
        } else {
            g = self
                .cv
                .wait_timeout_while(g, Duration::from_secs(5), |s| !s.target_reached)
                .unwrap()
                .0;
        }
        g.in_flight -= 1;
    }
}

struct ProbeShardStore {
    inner: Arc<LocalShardStore>,
    gate: Arc<ConcurrencyGate>,
    gate_enabled: AtomicBool,
}

impl ShardStore for ProbeShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }
    fn put_shard(&self, m: ShardMeta, i: &mut dyn Read) -> Result<()> {
        self.inner.put_shard(m, i)
    }
    fn get_shard(&self, k: ShardKey, o: &mut dyn Write) -> Result<ShardMeta> {
        if self.gate_enabled.load(Ordering::Acquire) {
            self.gate.enter_and_wait();
        }
        self.inner.get_shard(k, o)
    }
    fn get_shard_range(
        &self,
        k: ShardKey,
        off: u64,
        len: u64,
        o: &mut dyn Write,
    ) -> Result<ShardMeta> {
        if self.gate_enabled.load(Ordering::Acquire) {
            self.gate.enter_and_wait();
        }
        self.inner.get_shard_range(k, off, len, o)
    }
    fn head_shard(&self, k: ShardKey, v: bool) -> Result<ShardMeta> {
        self.inner.head_shard(k, v)
    }
    fn delete_shard(&self, k: ShardKey) -> Result<()> {
        self.inner.delete_shard(k)
    }
}

#[allow(clippy::type_complexity)]
fn make_cluster(
    dir: &std::path::Path,
    pool: &Pool,
    count: u8,
    gate: Option<&Arc<ConcurrencyGate>>,
) -> Result<(
    Vec<ReplicaTarget>,
    BTreeMap<ReplicaId, Arc<LocalShardStore>>,
    BTreeMap<ReplicaId, Arc<ProbeShardStore>>,
    BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
)> {
    let (mut targets, mut raw, mut probes, mut stores) = (
        Vec::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let shared_gate = gate
        .cloned()
        .unwrap_or_else(|| Arc::new(ConcurrencyGate::new(1)));
    for idx in 1..=count {
        let id = rep_id(idx);
        targets.push(make_target_ex(
            idx,
            &format!("node-{idx}"),
            None,
            &[&format!("nvme-{idx:02}")],
            MediaClass::Ssd,
            TierRole::Hybrid,
        ));
        let local = Arc::new(LocalShardStore::open(
            id,
            dir.join(format!("shards-{idx}")),
            pool.raw_store(),
        )?);
        let probe = Arc::new(ProbeShardStore {
            inner: local.clone(),
            gate: shared_gate.clone(),
            gate_enabled: AtomicBool::new(false),
        });
        raw.insert(id, local);
        probes.insert(id, probe.clone());
        stores.insert(id, probe as Arc<dyn ShardStore>);
    }
    Ok((targets, raw, probes, stores))
}

#[test]
fn scratch_pool_bounds_retained_entries_under_concurrency() {
    let pool = ScratchPool::new(2);
    let guards = [
        pool.acquire(),
        pool.acquire(),
        pool.acquire(),
        pool.acquire(),
    ];
    assert_eq!(pool.pooled_len(), 0);
    drop(guards);
    assert_eq!(pool.pooled_len(), 2);
}

#[test]
fn concurrent_reads_do_not_serialize_on_scratch_pool() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(dir.path(), "concurrent.img", 64 << 20, Limits::default())?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let gate = Arc::new(ConcurrencyGate::new(2));
    let scheme = ErasureScheme::Lrc {
        data_shards: 4,
        local_parities: 2,
        global_parities: 1,
    };
    let (targets, _raw, probes, stores) =
        make_cluster(dir.path(), &pool, scheme.total_shards() as u8, Some(&gate))?;
    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let payload = pattern_bytes(4 * 80 * 1024, 11);
    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: grp_id(10),
            segment: seg_id(10),
            scheme,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &stores,
            manifests: &repl_state,
        },
    )?;

    let reader = ErasureReader::borrowed(pool.raw_store(), &stores);
    probes
        .values()
        .for_each(|p| p.gate_enabled.store(true, Ordering::Release));
    let expected_slice = &payload[0..1024];
    let expected_digest = *blake3::hash(expected_slice).as_bytes();

    std::thread::scope(|scope| -> Result<()> {
        let hs: Vec<_> = (0..4)
            .map(|w| {
                scope.spawn({
                    let (reader, manifest, payload) = (&reader, &manifest, &payload);
                    move || -> Result<()> {
                        if w % 2 == 0 {
                            let (got, rep) = reader.read_segment_to_vec(manifest)?;
                            assert_eq!(got, *payload);
                            assert!(!rep.degraded);
                        } else {
                            let mut out = Vec::new();
                            let rep = reader.read_range_direct(
                                manifest,
                                0,
                                1024,
                                Some(expected_digest),
                                &mut out,
                            )?;
                            assert_eq!(out, expected_slice);
                            assert!(!rep.degraded);
                        }
                        Ok(())
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap()?;
        }
        Ok(())
    })?;
    assert!(gate.max_in_flight() >= 2);

    gate.reset();
    stores[&manifest.shards[0].replica].delete_shard(ShardKey {
        segment: manifest.segment,
        shard_index: 0,
    })?;
    let expected_shard0 = &payload[0..manifest.shard_bytes as usize];
    std::thread::scope(|scope| -> Result<()> {
        let hs: Vec<_> = (0..4)
            .map(|w| {
                scope.spawn({
                    let (reader, manifest, payload) = (&reader, &manifest, &payload);
                    move || -> Result<()> {
                        if w % 2 == 0 {
                            let (got, rep) = reader.read_segment_to_vec(manifest)?;
                            assert_eq!(got, *payload);
                            assert!(
                                rep.degraded
                                    && rep.local_lrc_repair
                                    && rep.missing_shards == vec![0]
                            );
                        } else {
                            let mut shard_out = Vec::new();
                            let rep = reader.read_shard_repaired(manifest, 0, &mut shard_out)?;
                            assert_eq!(shard_out, expected_shard0);
                            assert!(rep.degraded && rep.local_lrc_repair);
                        }
                        Ok(())
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap()?;
        }
        Ok(())
    })?;
    assert!(gate.max_in_flight() >= 2);
    assert!(reader.scratch.pooled_len() <= scratch::MAX_SCRATCH_POOL_ENTRIES);
    Ok(())
}

#[test]
fn parallel_multi_shard_read_range_and_direct_preserve_order_and_recover_multi_failure()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(dir.path(), "multi-batch.img", 64 << 20, Limits::default())?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let scheme = ErasureScheme::Lrc {
        data_shards: 6,
        local_parities: 2,
        global_parities: 2,
    };
    let (targets, raw, _probes, stores) =
        make_cluster(dir.path(), &pool, scheme.total_shards() as u8, None)?;
    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let payload = pattern_bytes(6 * 80 * 1024, 13);
    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: grp_id(11),
            segment: seg_id(11),
            scheme,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &stores,
            manifests: &repl_state,
        },
    )?;

    let (offset, length) = (1000u64, manifest.segment_bytes - 2000);
    let expected_slice = &payload[offset as usize..(offset + length) as usize];
    let expected_digest = *blake3::hash(expected_slice).as_bytes();
    let reader = ErasureReader::borrowed(pool.raw_store(), &stores);

    let mut out_range = Vec::new();
    let rep_range = reader.read_range(&manifest, offset, length, &mut out_range)?;
    assert_eq!(out_range, expected_slice);
    assert!(!rep_range.degraded && rep_range.shards_read == vec![0, 1, 2, 3, 4, 5]);

    let mut out_direct = Vec::new();
    let rep_direct = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut out_direct,
    )?;
    assert_eq!(out_direct, expected_slice);
    assert!(
        !rep_direct.degraded
            && rep_direct.shards_read == vec![0, 1, 2, 3, 4, 5]
            && rep_direct.range_bytes_fetched == length
    );

    let path1 = raw[&manifest.shards[1].replica].shard_path(ShardKey {
        segment: manifest.segment,
        shard_index: 1,
    });
    let mut f = OpenOptions::new().read(true).write(true).open(&path1)?;
    f.seek(SeekFrom::Start(4096 + 1024))?;
    f.write_all(&[0x5A; 32])?;
    f.sync_all()?;
    stores[&manifest.shards[4].replica].delete_shard(ShardKey {
        segment: manifest.segment,
        shard_index: 4,
    })?;

    let mut out_rec = Vec::new();
    let rep_rec = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut out_rec,
    )?;
    assert_eq!(out_rec, expected_slice);
    assert!(
        rep_rec.degraded
            && rep_rec.local_lrc_repair
            && rep_rec.corrupted_shards == vec![1]
            && rep_rec.missing_shards == vec![4]
    );

    stores[&manifest.shards[0].replica].delete_shard(ShardKey {
        segment: manifest.segment,
        shard_index: 0,
    })?;
    let mut out_global = Vec::new();
    let rep_global = reader.read_range_direct(
        &manifest,
        offset,
        length,
        Some(expected_digest),
        &mut out_global,
    )?;
    assert_eq!(out_global, expected_slice);
    assert!(
        rep_global.degraded
            && !rep_global.local_lrc_repair
            && rep_global.corrupted_shards == vec![1]
            && rep_global.missing_shards == vec![0, 4]
    );

    let mut bad_digest = expected_digest;
    bad_digest[0] ^= 0xFF;
    let mut bad_out = Vec::new();
    assert!(matches!(
        reader.read_range_direct(&manifest, offset, length, Some(bad_digest), &mut bad_out),
        Err(Error::Corruption(_))
    ));
    assert!(bad_out.is_empty());
    Ok(())
}
