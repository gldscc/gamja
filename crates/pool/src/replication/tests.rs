use super::*;
use crate::{
    Pool,
    approval::{Owner, Runtime},
};
use contracts::{
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, BrakeReason, ErasureScheme, FetchLogReply, FetchLogRequest, QuorumReplica,
        ReadFenceReply, ReadFenceRequest, ReconcilePolicy, ReplicaGroupId, ReplicaId,
        ReplicateReply, ReplicatedBatch, SegmentId, ShardDigest, ShardKey, ShardMeta, ShardStore,
        StripeHealth, StripeState,
    },
    routing::{OwnerEpoch, ShardId},
};
use filesystem::{
    BLOCK_BYTES,
    model::{Kind, SetAttributes},
};
use model::{DatasetId, Error, ObjectCondition, ObjectReference, Result};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{Cursor, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

fn id_replica(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn id_group(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn id_segment(n: u8) -> SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    SegmentId(b)
}

fn create_pool_image(dir: &Path, name: &str) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, 128 << 20, Limits::default())?);
    Ok(path)
}

fn open_shared_runtime(image: &Path) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving(&[image.to_path_buf()], None, Limits::default())?.into_runtime())
}

struct DispatchWorkers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl DispatchWorkers {
    fn start(runtime: &Arc<Runtime>, count: usize) -> Self {
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                while !rt.is_closed_and_idle()? {
                    match rt.dispatch_batch(Duration::from_millis(10)) {
                        Ok(_) => {}
                        Err(Error::OutcomeUnknown(_)) => break,
                        Err(error) => return Err(error),
                    }
                }
                Ok(())
            }));
        }
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }

    fn shutdown(self) -> Result<()> {
        let _ = self.runtime.close_admission();
        for handle in self.handles {
            let _ = handle.join().expect("worker panicked");
        }
        Ok(())
    }
}

/// Fault-injectable `QuorumReplica` wrapper supporting offline, slow stall, detach, and `StaleTerm`.
struct FaultyQuorumPeer {
    replica: ReplicaId,
    inner: std::sync::Mutex<Option<Arc<dyn QuorumReplica>>>,
    offline: AtomicBool,
    delay_ms: AtomicU64,
    force_stale_term: AtomicU64,
}

impl FaultyQuorumPeer {
    fn new(inner: Arc<dyn QuorumReplica>) -> Arc<Self> {
        Arc::new(Self {
            replica: inner.replica_id(),
            inner: std::sync::Mutex::new(Some(inner)),
            offline: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
            force_stale_term: AtomicU64::new(0),
        })
    }

    fn detach(&self) {
        self.set_offline(true);
        *self.inner.lock().unwrap() = None;
    }

    fn inner_arc(&self) -> Result<Arc<dyn QuorumReplica>> {
        self.inner.lock().unwrap().clone().ok_or_else(|| {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated peer crashed/detached",
            ))
        })
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Release);
    }

    fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::Release);
    }

    fn set_force_stale_term(&self, term: u64) {
        self.force_stale_term.store(term, Ordering::Release);
    }
}

impl QuorumReplica for FaultyQuorumPeer {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let delay = self.delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated peer offline",
            )));
        }
        let stale = self.force_stale_term.load(Ordering::Acquire);
        if stale > 0 {
            return Ok(ReplicateReply::StaleTerm {
                current_term: AuthorityTerm(stale),
            });
        }
        self.inner_arc()?.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated peer offline",
            )));
        }
        let stale = self.force_stale_term.load(Ordering::Acquire);
        if stale > 0 {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: AuthorityTerm(stale),
            });
        }
        self.inner_arc()?.read_fence(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated peer offline",
            )));
        }
        self.inner_arc()?.fetch_log(request)
    }
}

/// Counting + offline-injectable `ShardStore` wrapper to verify exact shard read counts & brakes.
struct InstrumentedShardStore {
    inner: Arc<LocalShardStore>,
    offline: AtomicBool,
    get_calls: AtomicUsize,
    head_calls: AtomicUsize,
    put_calls: AtomicUsize,
}

impl InstrumentedShardStore {
    fn new(inner: Arc<LocalShardStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            offline: AtomicBool::new(false),
            get_calls: AtomicUsize::new(0),
            head_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
        })
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Release);
    }

    fn reset_counts(&self) {
        self.get_calls.store(0, Ordering::Release);
        self.head_calls.store(0, Ordering::Release);
        self.put_calls.store(0, Ordering::Release);
    }

    fn get_calls(&self) -> usize {
        self.get_calls.load(Ordering::Acquire)
    }

    fn put_calls(&self) -> usize {
        self.put_calls.load(Ordering::Acquire)
    }
}

impl ShardStore for InstrumentedShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn std::io::Read) -> Result<()> {
        self.put_calls.fetch_add(1, Ordering::AcqRel);
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated shard node offline",
            )));
        }
        self.inner.put_shard(meta, input)
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated shard node offline",
            )));
        }
        self.inner.get_shard(key, output)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated shard node offline",
            )));
        }
        self.inner.get_shard_range(key, offset, length, output)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        self.head_calls.fetch_add(1, Ordering::AcqRel);
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated shard node offline",
            )));
        }
        self.inner.head_shard(key, verify_checksum)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "simulated shard node offline",
            )));
        }
        self.inner.delete_shard(key)
    }
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }

    fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs * 1000);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

fn flip_bit_on_disk(path: &Path, payload_offset: u64) -> Result<()> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    let mut byte = [0u8; 1];
    std::io::Read::read_exact(&mut file, &mut byte)?;
    byte[0] ^= 0x80;
    file.seek(SeekFrom::Start(4096 + payload_offset))?;
    file.write_all(&byte)?;
    file.sync_data()?;
    Ok(())
}

fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
    ReplicaTarget {
        replica: id_replica(idx),
        pool: format!("{idx:032x}"),
        node: format!("node-{idx:02}"),
        rack: Some(rack.to_owned()),
        backing_devices: vec![format!("nvme-{idx:02}")],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        draining: false,
        unhealthy: false,
    }
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}

// ---------------------------------------------------------------------------
// Tier 1 Tests
// ---------------------------------------------------------------------------

#[test]
fn tier1_quorum_3node_deterministic_apply_1_of_3_down_backfill_and_reopen_parity() -> Result<()> {
    const FILES_DS: DatasetId = DatasetId(10);
    const S3_DS: DatasetId = DatasetId(11);
    let dir = tempfile::tempdir()?;
    let group = id_group(1);

    let img_p = create_pool_image(dir.path(), "primary.img")?;
    let img_f1 = create_pool_image(dir.path(), "follower1.img")?;
    let img_f2 = create_pool_image(dir.path(), "follower2.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    // Initialize identical Block volume + Files inode across all 3 replicas before approved traffic.
    let shard = ShardId(1);
    let volume = VolumeId([7; 16]);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [8; 16],
    };
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };

    let mut inodes = Vec::new();
    for rt in [&rt_p, &rt_f1, &rt_f2] {
        let w = DispatchWorkers::start(rt, 1);
        let blk = rt.block_owner(shard);
        blk.create(volume, epoch, (16 * SECTOR_BYTES) as u64)?;
        blk.grant(volume, epoch, attachment)?;
        let fs = rt.filesystem(FILES_DS, true)?;
        let ino = fs
            .create_node(
                fs.root(),
                "shared.bin",
                Kind::File,
                &SetAttributes::default(),
                None,
            )
            .map_err(|e| Error::Backend(Box::new(e)))?;
        inodes.push(ino);
        drop((blk, fs));
        // Keep admission open on primary/followers by not closing; wait, Workers::shutdown closes admission!
        // Instead just stop the temp setup via block/fs direct? Wait: `create` ran via barrier on runtime!
        // So reopen cleanly or run without calling shutdown. Let's close & reopen cleanly!
        w.shutdown()?;
    }
    assert_eq!(inodes[0], inodes[1]);
    assert_eq!(inodes[1], inodes[2]);
    let file_inode = inodes[0];
    drop((rt_p, rt_f1, rt_f2));

    // Reopen all 3 runtimes fresh and attach Tier 1 Quorum replication!
    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let state_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
    let state_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));

    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_f1 = Arc::new(CatchupLog::open(
        dir.path().join("clog-f1"),
        rt_f1.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_f2 = Arc::new(CatchupLog::open(
        dir.path().join("clog-f2"),
        rt_f2.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);

    let applier_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        state_f1,
        log_f1,
    )?);
    let applier_f2 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        state_f2,
        log_f2,
    )?);
    let peer1 = FaultyQuorumPeer::new(applier_f1.clone());
    let peer2 = FaultyQuorumPeer::new(applier_f2.clone());

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "node-2".into(),
                client: peer1.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "node-3".into(),
                client: peer2.clone(),
            },
        ],
        state_p,
        log_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;

    let workers_p = DispatchWorkers::start(&rt_p, 2);

    // 1) Simulate 1-of-3 down: follower 2 is offline for orders 1..=3 so it genuinely falls behind!
    peer2.set_offline(true);

    let block_p = rt_p.block_owner(shard);
    let files_p = rt_p.filesystem(FILES_DS, false)?;
    let objs_p = rt_p.user_objects();

    let block_data = vec![0xB1; 2 * SECTOR_BYTES];
    block_p.write(access, 0, &block_data)?;
    let s3_data = b"replicated-s3-object-payload-v1";
    let obj_p =
        objs_p.put_object_bytes(S3_DS, "alpha", s3_data, ObjectCondition::Missing, b"meta")?;
    let file_data = vec![0xF2; BLOCK_BYTES];
    assert_eq!(
        files_p
            .write(file_inode, 0, &file_data)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        BLOCK_BYTES
    );

    // Verify ReadFence succeeds with 1-of-3 down!
    rt_p.read_fence()?;

    // Verify follower 2 is genuinely at order 0 (missed orders 1..=3 while offline).
    assert_eq!(rt_f2.last_order(), 0);

    // Verify follower 1 immediately has identical S3 OperationId and readable Block/Files/S3 data!
    let obj_f1 = rt_f1.head_object(S3_DS, "alpha").expect("f1 head alpha");
    let ObjectReference::Blob(rec_p) = &obj_p.reference else {
        panic!("expected blob ref");
    };
    let ObjectReference::Blob(rec_f1) = &obj_f1.reference else {
        panic!("expected blob ref");
    };
    assert_eq!(
        rec_p.operation_id, rec_f1.operation_id,
        "GJA2 origin must produce identical OperationId across Primary and Follower"
    );
    assert_eq!(obj_p, obj_f1);

    // 2) Bring follower 2 back online -> next write (order 4, prev_order=3) triggers REAL `LogGap`
    //    auto-backfill of orders 1..=3 from `CatchupLog` + order 4!
    //    Also set a 400ms delay on follower 2 to verify primary STILL commits without stalling on slow 3rd replica!
    peer2.set_delay_ms(400);
    peer2.set_offline(false);
    let slow_start = Instant::now();
    let obj_p2 = objs_p
        .put_object_bytes(
            S3_DS,
            "beta",
            b"after-recovery",
            ObjectCondition::Missing,
            &[],
        )
        .expect("primary put beta");
    assert!(
        slow_start.elapsed() < Duration::from_millis(350),
        "slow 3rd replica must NOT stall Tier 1 quorum commit (took {:?})",
        slow_start.elapsed()
    );
    peer2.set_delay_ms(0);

    // Wait briefly for peer2's background thread to finish backfilling orders 1..=3 + 4.
    let wait_start = Instant::now();
    while rt_f2.last_order() < rt_p.last_order() && wait_start.elapsed() < Duration::from_secs(3) {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rt_f2.last_order(), rt_p.last_order());
    assert_eq!(
        rt_f2.head_object(S3_DS, "alpha").expect("f2 head alpha"),
        obj_p
    );
    assert_eq!(
        rt_f2.head_object(S3_DS, "beta").expect("f2 head beta"),
        obj_p2
    );

    // 3) Checkpoint Primary AND both Followers, drop all, reopen, and verify full parity from COW!
    let batch = rt_p.checkpoint_batch_limit();
    while rt_p.checkpoint(batch).expect("primary checkpoint") != 0 {}
    while rt_f1.checkpoint(batch).expect("f1 checkpoint") != 0 {}
    while rt_f2.checkpoint(batch).expect("f2 checkpoint") != 0 {}

    drop((block_p, files_p, objs_p));
    workers_p.shutdown()?;
    coord.shutdown();
    drop((
        peer1, peer2, applier_f1, applier_f2, coord, rt_p, rt_f1, rt_f2,
    ));

    for (idx, img) in [&img_p, &img_f1, &img_f2].into_iter().enumerate() {
        let rt = open_shared_runtime(img).expect("reopen runtime");
        let blk = rt.block_owner(shard);
        let mut blk_out = vec![0u8; block_data.len()];
        blk.read(access, 0, &mut blk_out)
            .expect("reopen block read");
        assert_eq!(blk_out, block_data);

        let fs = rt.filesystem(FILES_DS, false).expect("reopen fs");
        let mut fs_out = vec![0u8; file_data.len()];
        assert_eq!(
            fs.read(file_inode, 0, &mut fs_out)
                .map_err(|e| Error::Backend(Box::new(e)))
                .expect("reopen files read"),
            file_data.len()
        );
        assert_eq!(fs_out, file_data);

        let head = rt
            .head_object(S3_DS, "alpha")
            .unwrap_or_else(|e| panic!("replica {idx} reopen head alpha: {e:?}"));
        assert_eq!(head, obj_p);
        let mut s3_out = Vec::new();
        rt.copy_object(S3_DS, "alpha", &mut s3_out)
            .unwrap_or_else(|e| panic!("replica {idx} reopen copy alpha: {e:?}"));
        assert_eq!(s3_out, s3_data);
    }
    Ok(())
}

#[test]
fn tier1_2_of_3_down_fences_outcome_unknown_without_advancing_visible() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(20);
    let dir = tempfile::tempdir()?;
    let group = id_group(2);

    let img_p = create_pool_image(dir.path(), "p.img")?;
    let img_f1 = create_pool_image(dir.path(), "f1.img")?;
    let img_f2 = create_pool_image(dir.path(), "f2.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let applier_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        Arc::new(ReplState::new(rt_f1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f1"),
            rt_f1.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let applier_f2 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        Arc::new(ReplState::new(rt_f2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f2"),
            rt_f2.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let peer1 = FaultyQuorumPeer::new(applier_f1);
    let peer2 = FaultyQuorumPeer::new(applier_f2);

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "n2".into(),
                client: peer1.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "n3".into(),
                client: peer2.clone(),
            },
        ],
        state_p,
        log_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    let objs = rt_p.user_objects();
    // Commit one healthy batch first.
    objs.put_object_bytes(S3_DS, "ok", b"committed", ObjectCondition::Missing, &[])?;
    let visible_after_first = rt_p.visible_sequences();
    assert_eq!(visible_after_first, [1, 0]);

    // Take BOTH followers down (2 of 3 unavailable -> quorum impossible).
    peer1.set_offline(true);
    peer2.set_offline(true);

    // ReadFence MUST fail with Conflict when quorum is lost!
    assert!(matches!(rt_p.read_fence(), Err(Error::Conflict(_))));

    // Write MUST fail with OutcomeUnknown, fence the journal, and NOT advance `visible`!
    let err = objs
        .put_object_bytes(S3_DS, "uncommitted", b"lost", ObjectCondition::Missing, &[])
        .expect_err("2-of-3 down must fail write");
    assert!(
        matches!(err, Error::OutcomeUnknown(_)),
        "expected OutcomeUnknown, got {err:?}"
    );
    assert_eq!(
        rt_p.visible_sequences(),
        visible_after_first,
        "visible frontier MUST NOT advance when quorum fails"
    );
    assert!(rt_p.require_healthy().is_err());

    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier1_stale_term_rejection_and_durable_step_down_for_read_fence_and_writes() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(21);
    let dir = tempfile::tempdir()?;
    let group = id_group(3);

    let img_p = create_pool_image(dir.path(), "p.img")?;
    let img_f1 = create_pool_image(dir.path(), "f1.img")?;
    let img_f2 = create_pool_image(dir.path(), "f2.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let peer1 = FaultyQuorumPeer::new(Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        Arc::new(ReplState::new(rt_f1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f1"),
            rt_f1.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?));
    let peer2 = FaultyQuorumPeer::new(Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        Arc::new(ReplState::new(rt_f2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f2"),
            rt_f2.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?));

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(2)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "n2".into(),
                client: peer1.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "n3".into(),
                client: peer2.clone(),
            },
        ],
        state_p.clone(),
        log_p.clone(),
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    // Depose primary by having peer 1 report higher term 5 (and peer 2 offline so peer 1 is decisive).
    peer2.set_offline(true);
    peer1.set_force_stale_term(5);

    // ReadFence detects StaleTerm(5), persists term 5 durably, steps down, and rejects with Conflict!
    assert!(matches!(rt_p.read_fence(), Err(Error::Conflict(_))));
    assert!(coord.is_stepped_down());
    assert_eq!(coord.current_term(), AuthorityTerm(5));
    assert_eq!(state_p.load_meta()?.unwrap().current_term, AuthorityTerm(5));

    // Subsequent writes hit `begin_batch()` pre-check and fail cleanly with Conflict BEFORE touching disk!
    let objs = rt_p.user_objects();
    let visible_before = rt_p.visible_sequences();
    let write_err = objs
        .put_object_bytes(S3_DS, "dep", b"nope", ObjectCondition::Missing, &[])
        .expect_err("stepped-down primary must reject writes");
    assert!(matches!(write_err, Error::Conflict(_)));
    assert_eq!(rt_p.visible_sequences(), visible_before);
    assert_eq!(rt_p.last_order(), 0);

    // Re-creating a coordinator on the same Store with stale term 4 MUST fail closed!
    let stale_start = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(4)),
        vec![],
        state_p,
        log_p,
        0,
        AuthorityTerm::ZERO,
    );
    assert!(matches!(stale_start, Err(Error::Conflict(_))));

    drop(objs);
    workers.shutdown()?;
    coord.shutdown();

    // Also verify StaleTerm encountered DURING a live write fences with OutcomeUnknown
    // without advancing `visible` and durably persists the higher term!
    let dir2 = tempfile::tempdir()?;
    let img_p2 = create_pool_image(dir2.path(), "p2.img")?;
    let img_f2 = create_pool_image(dir2.path(), "f2.img")?;
    let rt_p2 = open_shared_runtime(&img_p2)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;
    let state_p2 = Arc::new(ReplState::new(rt_p2.pool().raw_store()));
    let log_p2 = Arc::new(CatchupLog::open(
        dir2.path().join("clog-p2"),
        rt_p2.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let stale_peer = FaultyQuorumPeer::new(Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f2.clone(),
        Arc::new(ReplState::new(rt_f2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir2.path().join("clog-f2"),
            rt_f2.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?));
    stale_peer.set_force_stale_term(9);
    let coord2 = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(3)),
        vec![QuorumPeer {
            replica: id_replica(2),
            node: "n2".into(),
            client: stale_peer,
        }],
        state_p2.clone(),
        log_p2,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p2.attach_quorum(coord2.clone())?;
    let workers2 = DispatchWorkers::start(&rt_p2, 1);
    let objs2 = rt_p2.user_objects();
    let err = objs2
        .put_object_bytes(S3_DS, "k", b"v", ObjectCondition::Missing, &[])
        .expect_err("stale primary write must fail");
    assert!(matches!(err, Error::OutcomeUnknown(_)));
    assert_eq!(rt_p2.visible_sequences(), [0, 0]);
    assert!(coord2.is_stepped_down());
    assert_eq!(
        state_p2.load_meta()?.unwrap().current_term,
        AuthorityTerm(9)
    );
    drop(objs2);
    workers2.shutdown()?;
    coord2.shutdown();
    Ok(())
}

#[test]
fn tier1_fetch_log_catchup_after_restart_and_bounded_pruning_fail_closed() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(22);
    let dir = tempfile::tempdir()?;
    let group = id_group(4);

    let img_p = create_pool_image(dir.path(), "p.img")?;
    let img_f1 = create_pool_image(dir.path(), "f1.img")?;
    let img_f2 = create_pool_image(dir.path(), "f2.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;

    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let primary_applier = Arc::new(ReplicaApplier::new(
        group,
        id_replica(1),
        rt_p.clone(),
        state_p.clone(),
        log_p.clone(),
    )?);
    let applier_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        Arc::new(ReplState::new(rt_f1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f1"),
            rt_f1.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);

    // Start primary with follower 2 offline during 10 writes (including checkpointing on primary!).
    let rt_f2_init = open_shared_runtime(&img_f2)?;
    let applier_f2_init = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2_init.clone(),
        Arc::new(ReplState::new(rt_f2_init.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f2"),
            rt_f2_init.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let peer2 = FaultyQuorumPeer::new(applier_f2_init.clone());
    peer2.set_offline(true);

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "n2".into(),
                client: applier_f1.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "n3".into(),
                client: peer2.clone(),
            },
        ],
        state_p,
        log_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    primary_applier.attach_coordinator(&coord);
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    let objs = rt_p.user_objects();
    for i in 0..10u32 {
        objs.put_object_bytes(
            S3_DS,
            &format!("obj-{i:02}"),
            format!("payload-{i:02}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }
    let batch = rt_p.checkpoint_batch_limit();
    while rt_p.checkpoint(batch)? != 0 {}

    // Simulate follower 2 crash & full restart, then run `catch_up_from(&*primary_applier)`.
    peer2.detach();
    drop((peer2, applier_f2_init, rt_f2_init));
    let rt_f2 = open_shared_runtime(&img_f2)?;
    let applier_f2 = ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        Arc::new(ReplState::new(rt_f2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f2"),
            rt_f2.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?;
    let report = applier_f2.catch_up_from(primary_applier.as_ref())?;
    assert_eq!(report.applied_entries, 10);
    assert_eq!(report.durable_order, 10);
    assert_eq!(rt_f2.last_order(), 10);
    for i in 0..10u32 {
        let mut out = Vec::new();
        rt_f2.copy_object(S3_DS, &format!("obj-{i:02}"), &mut out)?;
        assert_eq!(out, format!("payload-{i:02}").as_bytes());
    }

    // Verify bounded `CatchupLog` pruning fails closed with `Error::Conflict` when cursor is evicted.
    let small_log = CatchupLog::open(
        dir.path().join("small-clog"),
        rt_p.pool().raw_store(),
        64 * 1024, // 64 KiB cap -> segment target 32 KiB
    )?;
    for order in 1..=8u64 {
        let payload = bytes::Bytes::from(vec![order as u8; 20 * 1024]);
        let batch = ReplicatedBatch {
            group,
            term: AuthorityTerm(1),
            leader: id_replica(1),
            prev_order: order - 1,
            prev_term: if order == 1 {
                AuthorityTerm::ZERO
            } else {
                AuthorityTerm(1)
            },
            leader_commit: order,
            entries: vec![contracts::replication::ReplicatedEntry {
                order,
                epoch: 1,
                origin_incarnation: [1; 16],
                origin_sequence: order,
                mutation: b"BLK1dummy".to_vec(),
                payload_hash: model::ChunkId::from_bytes(&payload),
                payload,
            }],
        };
        small_log.append(&batch)?;
    }
    assert!(
        small_log.earliest_retained_order() > 1,
        "oldest segment should have been evicted under 64 KiB cap"
    );
    assert!(matches!(
        small_log.fetch(0, 16, 1 << 20),
        Err(Error::Conflict(_))
    ));

    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier1_planned_step_down_and_promote_to_term_handoff() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(23);
    let dir = tempfile::tempdir()?;
    let group = id_group(6);

    let img_p = create_pool_image(dir.path(), "p.img")?;
    let img_f1 = create_pool_image(dir.path(), "f1.img")?;
    let img_f2 = create_pool_image(dir.path(), "f2.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;
    let rt_f2 = open_shared_runtime(&img_f2)?;

    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let applier_p = Arc::new(ReplicaApplier::new(
        group,
        id_replica(1),
        rt_p.clone(),
        state_p.clone(),
        log_p.clone(),
    )?);

    let state_f1 = Arc::new(ReplState::new(rt_f1.pool().raw_store()));
    let log_f1 = Arc::new(CatchupLog::open(
        dir.path().join("clog-f1"),
        rt_f1.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let applier_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        state_f1.clone(),
        log_f1.clone(),
    )?);

    let state_f2 = Arc::new(ReplState::new(rt_f2.pool().raw_store()));
    let log_f2 = Arc::new(CatchupLog::open(
        dir.path().join("clog-f2"),
        rt_f2.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let applier_f2 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_f2.clone(),
        state_f2.clone(),
        log_f2,
    )?);
    let peer_f2 = FaultyQuorumPeer::new(applier_f2.clone());

    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "n2".into(),
                client: applier_f1.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "n3".into(),
                client: peer_f2.clone(),
            },
        ],
        state_p.clone(),
        log_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    applier_p.attach_coordinator(&coord);
    rt_p.attach_quorum(coord.clone())?;
    let workers_p = DispatchWorkers::start(&rt_p, 1);

    let objs_p = rt_p.user_objects();
    for i in 1..=3u32 {
        objs_p.put_object_bytes(
            S3_DS,
            &format!("k-{i}"),
            format!("v-{i}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }

    // Mismatched expected_term fails closed without fencing active primary.
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(9), Duration::from_secs(2)),
        Err(Error::Conflict(_))
    ));
    assert!(!coord.is_stepped_down());

    // Pause follower 2 so only follower 1 catches order 4.
    peer_f2.set_offline(true);
    objs_p.put_object_bytes(S3_DS, "k-4", b"v-4", ObjectCondition::Missing, &[])?;

    // Planned step-down drains, persists final_order, and fences term 1.
    let (fenced_term, final_order) =
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    assert_eq!(fenced_term, AuthorityTerm(1));
    assert_eq!(final_order, 4);
    assert!(coord.is_stepped_down());
    assert_eq!(state_p.load_meta()?.unwrap().committed_order, 4);

    // Retry with same expected_term is idempotent.
    assert_eq!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?,
        (AuthorityTerm(1), 4)
    );

    // Stepped-down primary rejects subsequent writes BEFORE touching disk.
    let err = objs_p
        .put_object_bytes(S3_DS, "k-after", b"no", ObjectCondition::Missing, &[])
        .expect_err("stepped-down primary must reject writes");
    assert!(matches!(err, Error::Conflict(_)));
    assert_eq!(rt_p.last_order(), 4);

    // Lagging follower 2 (order 3 < 4) refuses promotion without burning term 2.
    assert!(matches!(
        applier_f2.promote_to_term(AuthorityTerm(2), final_order),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        state_f2.load_meta()?.unwrap().current_term,
        AuthorityTerm(1)
    );

    // Caught-up follower 1 rejects non-increasing term 1, then accepts term 2.
    assert!(matches!(
        applier_f1.promote_to_term(AuthorityTerm(1), final_order),
        Err(Error::Conflict(_))
    ));
    let promoted_order = applier_f1.promote_to_term(AuthorityTerm(2), final_order)?;
    assert_eq!(promoted_order, 4);
    let meta_f1 = state_f1.load_meta()?.unwrap();
    assert_eq!(meta_f1.current_term, AuthorityTerm(2));
    assert_eq!(meta_f1.committed_order, 4);

    // Old term-1 leader RPC is now rejected with StaleTerm(2).
    assert_eq!(
        applier_f1.read_fence(ReadFenceRequest {
            group,
            term: AuthorityTerm(1),
            leader: id_replica(1),
            read_order: 4,
        })?,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(2)
        }
    );

    // Bring follower 2 back online and promote follower 1 as active Primary at term 2.
    peer_f2.set_offline(false);
    let coord_f1 = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(2), AuthorityTerm(2)),
        vec![
            QuorumPeer {
                replica: id_replica(1),
                node: "n1".into(),
                client: applier_p.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "n3".into(),
                client: applier_f2.clone(),
            },
        ],
        state_f1,
        log_f1,
        promoted_order,
        AuthorityTerm(rt_f1.last_term()),
    )?;
    applier_f1.attach_coordinator(&coord_f1);
    rt_f1.attach_quorum(coord_f1.clone())?;
    let workers_f1 = DispatchWorkers::start(&rt_f1, 1);

    let objs_f1 = rt_f1.user_objects();
    objs_f1.put_object_bytes(S3_DS, "k-5", b"v-5", ObjectCondition::Missing, &[])?;
    assert_eq!(rt_f1.last_order(), 5);

    // Wait briefly for slow follower 2 LogGap backfill if still in flight, then verify all 3 replicas.
    let (fenced_t2, final_o2) =
        coord_f1.planned_step_down(AuthorityTerm(2), Duration::from_secs(5))?;
    assert_eq!((fenced_t2, final_o2), (AuthorityTerm(2), 5));

    for (name, rt) in [("p", &rt_p), ("f1", &rt_f1), ("f2", &rt_f2)] {
        for i in 1..=5u32 {
            let mut out = Vec::new();
            rt.copy_object(S3_DS, &format!("k-{i}"), &mut out)?;
            assert_eq!(out, format!("v-{i}").as_bytes(), "replica {name} key k-{i}");
        }
    }

    drop((objs_p, objs_f1));
    workers_p.shutdown()?;
    workers_f1.shutdown()?;
    coord.shutdown();
    coord_f1.shutdown();
    Ok(())
}

#[test]
fn tier1_planned_step_down_times_out_when_in_flight_batch_blocks() -> Result<()> {
    struct BlockingPeer {
        replica: ReplicaId,
        entered: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl QuorumReplica for BlockingPeer {
        fn replica_id(&self) -> ReplicaId {
            self.replica
        }
        fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
            {
                let mut flag = self.entered.0.lock().unwrap();
                *flag = true;
                self.entered.1.notify_all();
            }
            {
                let mut rel = self.release.0.lock().unwrap();
                while !*rel {
                    rel = self.release.1.wait(rel).unwrap();
                }
            }
            Ok(ReplicateReply::Accepted {
                term: batch.term,
                durable_order: batch.last_order(),
            })
        }
        fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
            Ok(ReadFenceReply::Confirmed {
                term: request.term,
                durable_order: 0,
            })
        }
        fn fetch_log(&self, _request: FetchLogRequest) -> Result<FetchLogReply> {
            Err(Error::NotFound)
        }
    }

    let dir = tempfile::tempdir()?;
    let group = id_group(7);
    let img = create_pool_image(dir.path(), "block.img")?;
    let rt = open_shared_runtime(&img)?;
    let state = Arc::new(ReplState::new(rt.pool().raw_store()));
    let log = Arc::new(CatchupLog::open(
        dir.path().join("clog"),
        rt.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let entered = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let peer = Arc::new(BlockingPeer {
        replica: id_replica(2),
        entered: entered.clone(),
        release: release.clone(),
    });
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: id_replica(2),
            node: "n2".into(),
            client: peer,
        }],
        state,
        log,
        0,
        AuthorityTerm::ZERO,
    )?;

    let coord_bg = coord.clone();
    let payload = bytes::Bytes::from_static(b"in-flight");
    let batch = ReplicatedBatch {
        group,
        term: AuthorityTerm(1),
        leader: id_replica(1),
        prev_order: 0,
        prev_term: AuthorityTerm::ZERO,
        leader_commit: 0,
        entries: vec![contracts::replication::ReplicatedEntry {
            order: 1,
            epoch: 1,
            origin_incarnation: [9; 16],
            origin_sequence: 1,
            mutation: b"BLK1inflight".to_vec(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    };
    let handle = std::thread::spawn(move || coord_bg.replicate_batch(batch));
    {
        let mut flag = entered.0.lock().unwrap();
        while !*flag {
            flag = entered.1.wait(flag).unwrap();
        }
    }

    // Timeout expires while batch is still in flight; admission stays closed!
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_millis(25)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));

    // Release blocked peer -> in-flight batch commits -> step-down retry succeeds cleanly!
    {
        let mut rel = release.0.lock().unwrap();
        *rel = true;
        release.1.notify_all();
    }
    handle.join().unwrap()?;
    let (fenced_term, final_order) =
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(2))?;
    assert_eq!((fenced_term, final_order), (AuthorityTerm(1), 1));
    coord.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 2 Tests
// ---------------------------------------------------------------------------

#[test]
fn tier2_local_shard_store_atomic_put_orphan_sweep_bitrot_scrub_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_pool_image(dir.path(), "s.img")?;
    let pool = Pool::open(&[img], Limits::default())?;
    let shard_root = dir.path().join("shards");
    std::fs::create_dir_all(shard_root.join("00"))?;
    let orphan_top = shard_root.join(".tmp-stale-top.shard");
    let orphan_sub = shard_root.join("00/.tmp-stale-sub.shard");
    std::fs::write(&orphan_top, b"partial")?;
    std::fs::write(&orphan_sub, b"partial")?;

    let store = LocalShardStore::open(id_replica(1), shard_root, pool.raw_store())?;
    assert!(!orphan_top.exists(), "top-level orphan tmp must be swept");
    assert!(!orphan_sub.exists(), "subdir orphan tmp must be swept");

    let key = ShardKey {
        segment: id_segment(9),
        shard_index: 1,
    };
    let data = pattern_bytes(96 * 1024 + 13, 0x33);
    let meta = ShardMeta {
        key,
        len: data.len() as u64,
        digest: ShardDigest::from_bytes(&data),
        manifest_epoch: 1,
    };

    // Wrong digest rejected fail-closed.
    let mut bad_data = data.clone();
    bad_data[500] ^= 1;
    assert!(matches!(
        store.put_shard(meta, &mut Cursor::new(&bad_data)),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(store.head_shard(key, false), Err(Error::NotFound)));

    // Valid put + idempotent retry.
    store.put_shard(meta, &mut Cursor::new(&data))?;
    store.put_shard(meta, &mut Cursor::new(&data))?;
    assert_eq!(store.head_shard(key, true)?, meta);
    assert_eq!(store.stats()?, (1, data.len() as u64));

    // Full get + range get.
    let mut full = Vec::new();
    store.get_shard(key, &mut full)?;
    assert_eq!(full, data);
    let mut slice = Vec::new();
    store.get_shard_range(key, 65500, 1024, &mut slice)?;
    assert_eq!(slice, &data[65500..66524]);

    // Flip 1 bit on disk -> `head_shard(verify=true)` & `get_shard` fail closed with Corruption!
    flip_bit_on_disk(&store.shard_path(key), 70000)?;
    assert!(matches!(
        store.head_shard(key, true),
        Err(Error::Corruption(_))
    ));
    let mut corrupt_out = Vec::new();
    assert!(matches!(
        store.get_shard(key, &mut corrupt_out),
        Err(Error::Corruption(_))
    ));

    // Delete is idempotent.
    store.delete_shard(key)?;
    store.delete_shard(key)?;
    assert_eq!(store.stats()?, (0, 0));
    Ok(())
}

#[test]
fn tier2_rs_2_1_seal_degraded_read_bitrot_and_self_heal_with_tier1_quorum_manifest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = id_group(5);
    let img_p = create_pool_image(dir.path(), "p.img")?;
    let img_f1 = create_pool_image(dir.path(), "f1.img")?;

    let rt_p = open_shared_runtime(&img_p)?;
    let rt_f1 = open_shared_runtime(&img_f1)?;

    // 2-replica Tier 1 quorum (primary + follower1) so Tier 2 `StripeManifest` replicates via `RPL1`!
    let state_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
    let log_p = Arc::new(CatchupLog::open(
        dir.path().join("clog-p"),
        rt_p.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let applier_f1 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_f1.clone(),
        Arc::new(ReplState::new(rt_f1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("clog-f1"),
            rt_f1.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: id_replica(2),
            node: "node-02".into(),
            client: applier_f1,
        }],
        state_p,
        log_p,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    // 4 storage nodes (3 used for RS(2,1) + 1 spare for relocation).
    let mut targets = Vec::new();
    let mut raw_stores = BTreeMap::new();
    let mut inst_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=4u8 {
        targets.push(make_target(idx, &format!("rack-{idx}")));
        let local = Arc::new(LocalShardStore::open(
            id_replica(idx),
            dir.path().join(format!("shards-{idx}")),
            rt_p.pool().raw_store(),
        )?);
        let inst = InstrumentedShardStore::new(local.clone());
        raw_stores.insert(id_replica(idx), local);
        inst_stores.insert(id_replica(idx), inst.clone());
        shard_stores.insert(id_replica(idx), inst);
    }

    let sealer = SegmentSealer::new(rt_p.pool().raw_store(), dir.path().join("seal-tmp"))?;
    let seg_id = id_segment(42);
    let payload = pattern_bytes(200 * 1024 + 37, 0x5A);

    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group,
            segment: seg_id,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: rt_p.as_ref(),
        },
    )?;
    assert_eq!(manifest.manifest_epoch, 1);
    assert_eq!(manifest.state, StripeState::Sealed);
    assert!(manifest.hot_local_released);

    // Verify `RPL1` replicated the `StripeManifest` to BOTH Primary AND Follower!
    assert_eq!(rt_p.get_stripe_manifest(seg_id)?, Some(manifest.clone()));
    assert_eq!(rt_f1.get_stripe_manifest(seg_id)?, Some(manifest.clone()));

    // Fast path read (zero degraded repairs).
    let reader = ErasureReader::new(rt_p.pool().raw_store(), shard_stores.clone());
    let (read_fast, rep_fast) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(read_fast, payload);
    assert!(!rep_fast.degraded);
    assert_eq!(rep_fast.shards_read, vec![0, 1]);

    // Corrupt shard 0 on disk -> degraded read detects BLAKE3 mismatch & reconstructs via RS(2,1) XOR!
    let s0_rep = manifest.shards[0].replica;
    let s0_path = raw_stores[&s0_rep].shard_path(ShardKey {
        segment: seg_id,
        shard_index: 0,
    });
    flip_bit_on_disk(&s0_path, 1234)?;
    let (read_deg, rep_deg) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(read_deg, payload);
    assert!(rep_deg.degraded);
    assert_eq!(rep_deg.corrupted_shards, vec![0]);
    assert!(rep_deg.shards_read.contains(&1) && rep_deg.shards_read.contains(&2));

    // SelfHealer heals confirmed online bit-rot IMMEDIATELY (even with 300s grace window)!
    let clock = ManualClock::new(1000);
    let policy = ReconcilePolicy {
        grace_window_secs: 300,
        ..ReconcilePolicy::default()
    };
    let healer = SelfHealer::new(rt_p.pool().raw_store(), policy, clock.clone())?;
    let cluster = ClusterSnapshot {
        targets: targets.clone(),
        stores: shard_stores.clone(),
    };
    let heal_rep = healer.sweep(rt_p.as_ref(), &cluster)?;
    assert_eq!(heal_rep.stripes_repaired, 1);
    assert_eq!(heal_rep.corrupt_shards_healed, 1);
    assert_eq!(heal_rep.shards_repaired, 1);
    assert_eq!(heal_rep.brake_triggered, None);

    let healed_manifest = rt_p.get_stripe_manifest(seg_id)?.expect("updated manifest");
    assert_eq!(healed_manifest.manifest_epoch, 2);
    // Follower also received epoch 2 via Tier 1 `RPL1`!
    assert_eq!(
        rt_f1.get_stripe_manifest(seg_id)?,
        Some(healed_manifest.clone())
    );
    assert_eq!(
        healer.inspect_stripe_health(&healed_manifest, &cluster)?,
        StripeHealth::Healthy
    );

    // Verify fast read succeeds cleanly after self-heal!
    let (read_post, rep_post) = reader.read_segment_to_vec(&healed_manifest)?;
    assert_eq!(read_post, payload);
    assert!(!rep_post.degraded);

    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier2_lrc_12_2_2_half_bandwidth_6_shard_local_repair_and_multi_shard_self_heal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_pool_image(dir.path(), "lrc.img")?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let group = id_group(6);

    // 19 storage nodes across 4 racks (16 for LRC(12,2,2) + 3 disjoint spares for multi-shard heal!).
    let mut targets = Vec::new();
    let mut raw_stores = BTreeMap::new();
    let mut inst_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=19u8 {
        let rack = format!("rack-{}", (idx - 1) % 4);
        targets.push(make_target(idx, &rack));
        let local = Arc::new(LocalShardStore::open(
            id_replica(idx),
            dir.path().join(format!("lrc-shards-{idx:02}")),
            pool.raw_store(),
        )?);
        let inst = InstrumentedShardStore::new(local.clone());
        raw_stores.insert(id_replica(idx), local);
        inst_stores.insert(id_replica(idx), inst.clone());
        shard_stores.insert(id_replica(idx), inst);
    }

    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let seg_id = id_segment(77);
    // 12 * 80 KiB = 960 KiB (> 64 KiB chunk size so streaming across multiple chunks is exercised!)
    let shard_len = 80 * 1024usize;
    let payload = pattern_bytes(12 * shard_len, 0xC4);

    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group,
            segment: seg_id,
            scheme: ErasureScheme::LRC_12_2_2,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;
    assert_eq!(manifest.shards.len(), 16);
    assert_eq!(manifest.shard_bytes, shard_len as u64);

    let reader = ErasureReader::new(pool.raw_store(), shard_stores.clone());

    // 1) Delete shard 3 (local group 0 = {0,1,2,3,4,5, local=12}) -> degraded range read of shard 3
    //    MUST use LRC local pure-XOR reading ONLY 6 shards: [0, 1, 2, 4, 5, 12]!
    let s3_rep = manifest.shards[3].replica;
    inst_stores[&s3_rep].set_offline(true);
    for inst in inst_stores.values() {
        inst.reset_counts();
    }

    let mut recovered_s3 = Vec::new();
    let rep_missing = reader.read_range(
        &manifest,
        (3 * shard_len) as u64,
        shard_len as u64,
        &mut recovered_s3,
    )?;
    assert_eq!(recovered_s3, &payload[3 * shard_len..4 * shard_len]);
    assert!(rep_missing.degraded);
    assert!(
        rep_missing.local_lrc_repair,
        "single-shard LRC(12,2,2) loss MUST use local XOR repair"
    );
    assert_eq!(rep_missing.missing_shards, vec![3]);
    assert_eq!(
        rep_missing.shards_read,
        vec![0, 1, 2, 4, 5, 12],
        "LRC(12,2,2) local repair MUST read ONLY 6 local peers!"
    );
    assert_eq!(rep_missing.shards_read.len(), 6);
    // Double-check physical RPC counters: shards 6..11, 13, 14, 15 had ZERO reads!
    for untouched in [6usize, 7, 8, 9, 10, 11, 13, 14, 15] {
        let r = manifest.shards[untouched].replica;
        assert_eq!(
            inst_stores[&r].get_calls(),
            0,
            "shard {untouched} must NOT be read during local group 0 repair"
        );
    }

    // 2) Restore shard 3, corrupt shard 9 on disk (local group 1 = {6,7,8,9,10,11, local=13}) ->
    //    BLAKE3 corruption detected and repaired via LRC local XOR reading ONLY 6 peers!
    inst_stores[&s3_rep].set_offline(false);
    let s9_rep = manifest.shards[9].replica;
    flip_bit_on_disk(
        &raw_stores[&s9_rep].shard_path(ShardKey {
            segment: seg_id,
            shard_index: 9,
        }),
        70_000,
    )?;
    for inst in inst_stores.values() {
        inst.reset_counts();
    }

    let mut recovered_s9 = Vec::new();
    let rep_corrupt = reader.read_range(
        &manifest,
        (9 * shard_len) as u64,
        shard_len as u64,
        &mut recovered_s9,
    )?;
    assert_eq!(recovered_s9, &payload[9 * shard_len..10 * shard_len]);
    assert!(rep_corrupt.degraded);
    assert!(rep_corrupt.local_lrc_repair);
    assert_eq!(rep_corrupt.corrupted_shards, vec![9]);
    assert_eq!(rep_corrupt.shards_read, vec![6, 7, 8, 10, 11, 13]);
    assert_eq!(rep_corrupt.shards_read.len(), 6);

    // 3) Multi-shard loss: take shard 0, shard 1 (same local group 0!), AND shard 9 (corrupt) out ->
    //    3 simultaneous losses in LRC(12,2,2) recover via global elimination + heal cleanly onto 3 spares!
    let s0_rep = manifest.shards[0].replica;
    let s1_rep = manifest.shards[1].replica;
    inst_stores[&s0_rep].set_offline(true);
    inst_stores[&s1_rep].set_offline(true);
    for t in &mut targets {
        if t.replica == s0_rep || t.replica == s1_rep {
            t.unhealthy = true;
        }
    }

    let (full_multi, rep_multi) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(full_multi, payload);
    assert!(rep_multi.degraded);
    assert!(!rep_multi.local_lrc_repair);

    // SelfHealer with grace_window = 0 heals all 3 degraded shards (0 & 1 relocated to disjoint spares,
    // shard 9 healed in-place on online node) and advances manifest_epoch to 2!
    let clock = ManualClock::new(0);
    let policy = ReconcilePolicy {
        grace_window_secs: 0,
        ..ReconcilePolicy::default()
    };
    let healer = SelfHealer::new(pool.raw_store(), policy, clock)?;
    let cluster = ClusterSnapshot {
        targets: targets.clone(),
        stores: shard_stores.clone(),
    };
    let heal = healer.sweep(&repl_state, &cluster)?;
    assert_eq!(heal.stripes_repaired, 1);
    assert_eq!(heal.shards_repaired, 3);
    assert_eq!(heal.corrupt_shards_healed, 1);
    assert_eq!(heal.brake_triggered, None);

    let healed = repl_state
        .get_stripe_manifest(seg_id)?
        .expect("healed manifest");
    assert_eq!(healed.manifest_epoch, 2);
    healed.validate()?; // Enforces strict unique replica & unique node across all 16 shards!
    assert_ne!(healed.shards[0].replica, s0_rep);
    assert_ne!(healed.shards[1].replica, s1_rep);

    // Full fast-path read succeeds with zero degradation after multi-shard heal!
    let (after_heal, rep_after) = reader.read_segment_to_vec(&healed)?;
    assert_eq!(after_heal, payload);
    assert!(!rep_after.degraded);
    Ok(())
}

#[test]
fn tier2_self_healer_enforces_all_three_safety_brakes_deterministically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_pool_image(dir.path(), "brakes.img")?;
    let pool = Pool::open(&[img], Limits::default())?;
    let repl_state = ReplState::new(pool.raw_store());
    let group = id_group(7);

    // 4 nodes for RS(2,1) + 1 spare.
    let mut targets = Vec::new();
    let mut raw_stores = BTreeMap::new();
    let mut inst_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=4u8 {
        targets.push(make_target(idx, &format!("rack-{idx}")));
        let local = Arc::new(LocalShardStore::open(
            id_replica(idx),
            dir.path().join(format!("b-shards-{idx}")),
            pool.raw_store(),
        )?);
        let inst = InstrumentedShardStore::new(local.clone());
        raw_stores.insert(id_replica(idx), local);
        inst_stores.insert(id_replica(idx), inst.clone());
        shard_stores.insert(id_replica(idx), inst);
    }

    let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
    let seg1 = id_segment(1);
    let seg2 = id_segment(2);
    let seg3 = id_segment(3);
    // 128 KiB segments -> 64 KiB shards for RS(2,1).
    let data1 = pattern_bytes(128 * 1024, 0x11);
    let data2 = pattern_bytes(128 * 1024, 0x22);
    let data3 = pattern_bytes(128 * 1024, 0x33);
    let m1 = sealer.seal_bytes(
        &data1,
        SealRequest {
            group,
            segment: seg1,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;
    let m2 = sealer.seal_bytes(
        &data2,
        SealRequest {
            group,
            segment: seg2,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;
    let m3 = sealer.seal_bytes(
        &data3,
        SealRequest {
            group,
            segment: seg3,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;
    assert_eq!(m1.shard_bytes, 64 * 1024);
    assert_eq!(m2.shard_bytes, 64 * 1024);
    assert_eq!(m3.shard_bytes, 64 * 1024);

    let clock = ManualClock::new(10_000);
    let policy = ReconcilePolicy {
        grace_window_secs: 300,
        max_repair_bytes_per_sec: 64 * 1024, // Exactly 1 shard per second!
        max_unhealthy_node_bps: 3334,        // 33.34%: 1/4 = 25% allowed, 2/4 = 50% trips!
        max_stripes_per_sweep: 16,
        sweep_interval_ms: 1000,
        verify_checksums_on_scrub: true,
    };
    let healer = SelfHealer::new(pool.raw_store(), policy, clock.clone())?;

    // -----------------------------------------------------------------------
    // BRAKE #1: Down-node ratio circuit breaker (2 of 4 = 50% > 33.34%)
    // -----------------------------------------------------------------------
    let mut storm_targets = targets.clone();
    storm_targets[0].unhealthy = true;
    storm_targets[1].unhealthy = true;
    for inst in inst_stores.values() {
        inst.reset_counts();
    }
    let storm_report = healer.sweep(
        &repl_state,
        &ClusterSnapshot {
            targets: storm_targets,
            stores: shard_stores.clone(),
        },
    )?;
    assert_eq!(
        storm_report.brake_triggered,
        Some(BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes: 2,
            total_nodes: 4,
            limit_bps: 3334,
        })
    );
    assert_eq!(storm_report.stripes_scanned, 0);
    assert_eq!(storm_report.shards_repaired, 0);
    assert!(
        inst_stores
            .values()
            .all(|s| s.get_calls() == 0 && s.put_calls() == 0),
        "circuit breaker must abort BEFORE issuing any repair traffic"
    );

    // -----------------------------------------------------------------------
    // BRAKE #2: Grace Window suppresses missing shards, while online bit-rot heals IMMEDIATELY!
    // -----------------------------------------------------------------------
    // Mark `down_rep` unhealthy (1/4 = 25% <= 33.34%), affecting m1 (shard 2); also delete one shard
    // of m2 so BOTH m1 & m2 have a missing shard while m3 stays healthy (or pick m3 excluding down_rep).
    let down_rep = m1.shards[2].replica;
    let mut one_down_targets = targets.clone();
    for t in &mut one_down_targets {
        if t.replica == down_rep {
            t.unhealthy = true;
        }
    }
    inst_stores[&down_rep].set_offline(true);

    // Ensure m2 has exactly 1 missing shard and m3 has 0 missing shards (re-seal m3 excluding down_rep).
    repl_state.delete_stripe_manifest(seg3, Some(1))?;
    let mut exclude_down = BTreeSet::new();
    exclude_down.insert(down_rep);
    let m3 = sealer.seal_bytes(
        &data3,
        SealRequest {
            group,
            segment: seg3,
            scheme: ErasureScheme::RS_2_1,
            targets: &targets,
            exclude_replicas: &exclude_down,
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;
    if !m2.shards.iter().any(|s| s.replica == down_rep) {
        let rep = m2.shards[2].replica;
        raw_stores[&rep].delete_shard(ShardKey {
            segment: seg2,
            shard_index: 2,
        })?;
    }

    let cluster_one_down = ClusterSnapshot {
        targets: one_down_targets.clone(),
        stores: shard_stores.clone(),
    };

    // At t = 0: seg1 & seg2 degraded, suppressed by 300s grace window; seg3 healthy!
    let rep_t0 = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(rep_t0.stripes_degraded, 2);
    assert_eq!(rep_t0.stripes_healthy, 1);
    assert_eq!(rep_t0.shards_repaired, 0);
    assert_eq!(
        rep_t0.brake_triggered,
        Some(BrakeReason::GraceWindowPending)
    );

    // At t = 299s: still suppressed!
    clock.advance_secs(299);
    let rep_t299 = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(rep_t299.shards_repaired, 0);
    assert_eq!(
        rep_t299.brake_triggered,
        Some(BrakeReason::GraceWindowPending)
    );

    // Inject confirmed BLAKE3 bit-rot on an ONLINE healthy shard of seg3 (shard 0)!
    // Even while seg1 & seg2 remain suppressed by grace window (t = 299s), bit-rot heals IMMEDIATELY!
    let online_rep = m3.shards[0].replica;
    assert_ne!(online_rep, down_rep);
    flip_bit_on_disk(
        &raw_stores[&online_rep].shard_path(ShardKey {
            segment: seg3,
            shard_index: 0,
        }),
        4096,
    )?;
    let rep_bitrot = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(rep_bitrot.corrupt_shards_healed, 1);
    assert_eq!(rep_bitrot.shards_repaired, 1);
    assert_eq!(rep_bitrot.bytes_repaired, 64 * 1024);
    assert_eq!(
        repl_state
            .get_stripe_manifest(seg3)?
            .unwrap()
            .manifest_epoch,
        2
    );

    // -----------------------------------------------------------------------
    // BRAKE #3: Bandwidth Throttle Token Bucket (64 KiB/s -> 1 shard per second)
    // -----------------------------------------------------------------------
    // Bit-rot heal just spent 64 KiB at t = 299s -> tokens = 0!
    // Advance +1s to t = 300s: grace window expires for BOTH seg1 & seg2, AND 64 KiB refills!
    clock.advance_secs(1);
    let rep_t300 = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(
        rep_t300.shards_repaired, 1,
        "64 KiB/s budget must repair exactly 1 shard (seg1) and pause before seg2"
    );
    assert_eq!(rep_t300.bytes_repaired, 64 * 1024);
    assert_eq!(
        rep_t300.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // Advance only +500ms (32 KiB refilled < 64 KiB needed for seg2): STILL throttled!
    clock.advance_ms(500);
    let rep_t300_5 = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(rep_t300_5.shards_repaired, 0);
    assert_eq!(
        rep_t300_5.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // Advance another +500ms (total +1000ms -> 64 KiB refilled): seg2 now repairs cleanly!
    clock.advance_ms(500);
    let rep_t301 = healer.sweep(&repl_state, &cluster_one_down)?;
    assert_eq!(rep_t301.shards_repaired, 1);
    assert_eq!(rep_t301.bytes_repaired, 64 * 1024);
    assert_eq!(rep_t301.brake_triggered, None);

    // All three segments now read back cleanly on the fast path!
    let reader = ErasureReader::new(pool.raw_store(), shard_stores);
    let m1_final = repl_state.get_stripe_manifest(seg1)?.unwrap();
    let m2_final = repl_state.get_stripe_manifest(seg2)?.unwrap();
    let m3_final = repl_state.get_stripe_manifest(seg3)?.unwrap();
    assert_eq!(m1_final.manifest_epoch, 2);
    assert_eq!(m2_final.manifest_epoch, 2);
    assert_eq!(m3_final.manifest_epoch, 2);
    let (r1, rep1) = reader.read_segment_to_vec(&m1_final)?;
    let (r2, rep2) = reader.read_segment_to_vec(&m2_final)?;
    let (r3, rep3) = reader.read_segment_to_vec(&m3_final)?;
    assert_eq!(r1, data1);
    assert_eq!(r2, data2);
    assert_eq!(r3, data3);
    assert!(!rep1.degraded);
    assert!(!rep2.degraded);
    assert!(!rep3.degraded);
    Ok(())
}
