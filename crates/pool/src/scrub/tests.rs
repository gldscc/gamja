use super::*;
use crate::{
    Pool,
    test_support::{
        create_image, grp_id, pattern_bytes,
        replication::{ShardCluster, flip_bit_on_disk},
        seg_id,
    },
};
use contracts::replication::{ErasureScheme, ShardKey, ShardMeta};
use model::{DatasetId, ObjectCondition, exec::global_fanout_pool};
use parking_lot::Condvar;
use replication::{ErasureReader, ReplState, SegmentSealer};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    sync::atomic::{AtomicBool, AtomicUsize},
    time::{Duration, Instant},
};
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
        let mut ext_key2 = EXTENT_REF_PREFIX.to_vec();
        ext_key2.extend_from_slice(b"vec/1/1");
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
            )?;
            let addr2 = tx.append_bytes(&ext_payload)?;
            tx.put(
                &ext_key2,
                &ExtentRef {
                    address: addr2,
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

struct ConcurrentGate {
    target: usize,
    arrived: Mutex<usize>,
    ready: Condvar,
}

impl ConcurrentGate {
    fn new(target: usize) -> Self {
        Self {
            target,
            arrived: Mutex::new(0),
            ready: Condvar::new(),
        }
    }

    fn arrive_and_wait(&self, timeout: Duration) -> bool {
        let mut arrived = self.arrived.lock();
        *arrived += 1;
        if *arrived >= self.target {
            self.ready.notify_all();
            return true;
        }
        let deadline = Instant::now() + timeout;
        while *arrived < self.target {
            if self.ready.wait_until(&mut arrived, deadline).timed_out() {
                return *arrived >= self.target;
            }
        }
        true
    }
}

struct OneShotSignal {
    done: Mutex<bool>,
    ready: Condvar,
}

impl OneShotSignal {
    fn new() -> Self {
        Self {
            done: Mutex::new(false),
            ready: Condvar::new(),
        }
    }

    fn signal(&self) {
        let mut done = self.done.lock();
        *done = true;
        self.ready.notify_all();
    }

    fn wait(&self, timeout: Duration) -> bool {
        let mut done = self.done.lock();
        let deadline = Instant::now() + timeout;
        while !*done {
            if self.ready.wait_until(&mut done, deadline).timed_out() {
                return *done;
            }
        }
        true
    }
}

struct ParallelProbeStats {
    gate: ConcurrentGate,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    gate_timeouts: AtomicUsize,
    non_background_io: AtomicUsize,
}

impl ParallelProbeStats {
    fn new(target_concurrency: usize) -> Self {
        Self {
            gate: ConcurrentGate::new(target_concurrency),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            gate_timeouts: AtomicUsize::new(0),
            non_background_io: AtomicUsize::new(0),
        }
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InstrumentedShardStore {
    inner: Arc<dyn ShardStore>,
    stats: Arc<ParallelProbeStats>,
    unavailable: bool,
    wait_for_peer: Option<Arc<OneShotSignal>>,
    signal_peer: Option<Arc<OneShotSignal>>,
    wait_once: AtomicBool,
}

impl InstrumentedShardStore {
    fn new(
        inner: Arc<dyn ShardStore>,
        stats: Arc<ParallelProbeStats>,
        unavailable: bool,
        wait_for_peer: Option<Arc<OneShotSignal>>,
        signal_peer: Option<Arc<OneShotSignal>>,
    ) -> Self {
        let has_wait = wait_for_peer.is_some();
        Self {
            inner,
            stats,
            unavailable,
            wait_for_peer,
            signal_peer,
            wait_once: AtomicBool::new(has_wait),
        }
    }

    fn unavailable_err() -> Error {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "simulated unavailable shard store",
        ))
    }
}

impl ShardStore for InstrumentedShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        self.inner.put_shard(meta, input)
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        if io::current() != io::Class::Background {
            self.stats.non_background_io.fetch_add(1, Ordering::Relaxed);
        }
        let current = self.stats.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        let _guard = InFlightGuard(&self.stats.in_flight);
        self.stats
            .max_in_flight
            .fetch_max(current, Ordering::AcqRel);

        if !self.stats.gate.arrive_and_wait(Duration::from_secs(5)) {
            self.stats.gate_timeouts.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(peer) = &self.wait_for_peer
            && self.wait_once.swap(false, Ordering::AcqRel)
            && !peer.wait(Duration::from_secs(5))
        {
            self.stats.gate_timeouts.fetch_add(1, Ordering::AcqRel);
        }
        if self.unavailable {
            return Err(Self::unavailable_err());
        }
        let result = self.inner.get_shard(key, output);
        if let Some(peer) = &self.signal_peer {
            peer.signal();
        }
        result
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        if self.unavailable {
            return Err(Self::unavailable_err());
        }
        self.inner.get_shard_range(key, offset, length, output)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        if self.unavailable {
            return Err(Self::unavailable_err());
        }
        self.inner.head_shard(key, verify_checksum)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.inner.delete_shard(key)
    }
}

#[test]
fn tier2_scrub_verifies_shards_concurrently_and_repairs_in_deterministic_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-parallel.img",
        128 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    let scheme = ErasureScheme::Rs {
        data_shards: 4,
        parity_shards: 3,
    };
    let total_shards = scheme.total_shards();
    let cluster = ShardCluster::open(dir.path(), &store, total_shards as u8, 3)?;
    let repl_state = ReplState::new(store.clone());
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let payload = pattern_bytes(256 * 1024, 42);
    let manifest = cluster.seal(
        &sealer,
        grp_id(7),
        seg_id(7),
        scheme,
        &payload,
        &repl_state,
        &BTreeSet::new(),
    )?;

    // Corrupt shards 1 and 4 on disk; mark shard 5 unavailable. With RS(4,3) (m=3),
    // both corrupt shards must be repaired while excluding the unavailable shard.
    for victim_idx in [1usize, 4usize] {
        let victim = &manifest.shards[victim_idx];
        flip_bit_on_disk(
            &cluster.raw_stores[&victim.replica].shard_path(ShardKey {
                segment: manifest.segment,
                shard_index: victim.shard_index,
            }),
            128,
        )?;
    }

    let expected_concurrency = (global_fanout_pool().active_workers() + 1).min(total_shards);
    assert!(
        expected_concurrency >= 2,
        "global fanout pool should support at least 2 concurrent shard checks"
    );

    let stats = Arc::new(ParallelProbeStats::new(expected_concurrency));
    // Force shard 1 to finish its verification check strictly AFTER shard 4 completes,
    // proving repair ordering still follows deterministic placement order ([1, 4]).
    let shard4_checked = Arc::new(OneShotSignal::new());
    let mut wrapped_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for placement in &manifest.shards {
        let inner = Arc::clone(&cluster.stores[&placement.replica]);
        let unavailable = placement.shard_index == 5;
        let wait_for_peer = (placement.shard_index == 1).then(|| Arc::clone(&shard4_checked));
        let signal_peer = (placement.shard_index == 4).then(|| Arc::clone(&shard4_checked));
        wrapped_stores.insert(
            placement.replica,
            Arc::new(InstrumentedShardStore::new(
                inner,
                Arc::clone(&stats),
                unavailable,
                wait_for_peer,
                signal_peer,
            )),
        );
    }

    let scrubber = BitRotScrubber::new(store.clone())?;
    let report = scrubber.scrub_tier2_stripes(&repl_state, &wrapped_stores)?;

    assert_eq!(stats.gate_timeouts.load(Ordering::Acquire), 0);
    assert_eq!(stats.non_background_io.load(Ordering::Relaxed), 0);
    assert!(
        stats.max_in_flight.load(Ordering::Acquire) >= expected_concurrency,
        "expected >= {expected_concurrency} overlapping shard checks, saw {}",
        stats.max_in_flight.load(Ordering::Acquire)
    );
    assert_eq!(
        (
            report.shards_checked,
            report.corruptions_detected,
            report.corruptions_repaired,
        ),
        (total_shards as u64, 2, 2)
    );

    let repaired_order: Vec<u8> = report
        .findings
        .iter()
        .filter_map(|finding| match finding {
            ScrubFinding::Tier2ShardRepaired { shard_index, .. } => Some(*shard_index),
            _ => None,
        })
        .collect();
    assert_eq!(repaired_order, vec![1, 4]);

    // Second pass with shard 5 completely omitted from `stores` verifies missing-store
    // placements still count as checked/unavailable while present shards run concurrently.
    let present_shards = total_shards - 1;
    let pass2_concurrency = (global_fanout_pool().active_workers() + 1).min(present_shards);
    let pass2_stats = Arc::new(ParallelProbeStats::new(pass2_concurrency));
    let mut partial_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for placement in &manifest.shards {
        if placement.shard_index == 5 {
            continue;
        }
        partial_stores.insert(
            placement.replica,
            Arc::new(InstrumentedShardStore::new(
                Arc::clone(&cluster.stores[&placement.replica]),
                Arc::clone(&pass2_stats),
                false,
                None,
                None,
            )),
        );
    }

    let pass2_report = scrubber.scrub_tier2_stripes(&repl_state, &partial_stores)?;
    assert_eq!(pass2_stats.gate_timeouts.load(Ordering::Acquire), 0);
    assert!(pass2_stats.max_in_flight.load(Ordering::Acquire) >= pass2_concurrency);
    assert_eq!(
        (
            pass2_report.shards_checked,
            pass2_report.corruptions_detected,
            pass2_report.corruptions_repaired,
        ),
        (total_shards as u64, 0, 0)
    );

    let (reconstructed, read_report) =
        ErasureReader::new(store, cluster.stores).read_segment_to_vec(&manifest)?;
    assert_eq!(reconstructed, payload);
    assert!(!read_report.degraded && read_report.corrupted_shards.is_empty());
    Ok(())
}

#[test]
fn scrub_repair_buffer_deletes_temp_file_on_drop_and_sweeps_stale_temps() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-tmp.img",
        16 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let tmp_dir = dir.path().join("scrub-tmp");
    std::fs::create_dir_all(&tmp_dir)?;

    // Plant an unrelated file and a stale scrub temp file.
    let keep_file = tmp_dir.join("keep-me.txt");
    let stale_tmp = tmp_dir.join("gamja-scrub-repair-deadbeef00000001.tmp");
    model::fs::atomic_write(&keep_file, b"keep", None)?;
    model::fs::atomic_write(&stale_tmp, b"stale", None)?;

    // Dropping `ScrubRepairBuffer` directly (simulating repair error before `into_reader`)
    // must delete its temp file immediately!
    let mut buf = super::tier2::ScrubRepairBuffer::new_in(
        &pool,
        super::MAX_IN_MEMORY_REPAIR_BYTES + 4096,
        &tmp_dir,
    )?;
    buf.write_all(b"partial-repair-bytes")?;
    let active_count = std::fs::read_dir(&tmp_dir)?
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("gamja-scrub-repair-"))
        })
        .count();
    assert!(active_count >= 1);
    drop(buf);

    // Explicitly sweep stale files with max_age = 0 and verify zero scrub temp files remain
    // while `keep-me.txt` is preserved.
    super::tier2::sweep_stale_repair_temps_in(&tmp_dir, Duration::ZERO);
    let remaining: Vec<_> = std::fs::read_dir(&tmp_dir)?
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining, vec!["keep-me.txt".to_owned()]);
    Ok(())
}
