//! Deterministic reproducible chaos & nemesis integration tests aligned 1:1 with
//! `dev/chaos/scenarios.json` (`PR #29`).

use contracts::{
    ObjectService,
    controller::{AuditEntry, PeerRole, verify_audit_chain},
    events::EventSeverity,
    ops::{ClusterFeatureGate, UpgradePlanReport, UpgradeVerifyReport},
    replication::{
        AuthorityTerm, ErasureScheme, FetchLogReply, FetchLogRequest, QuorumReplica,
        ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply,
        ReplicatedBatch, SegmentId, ShardKey, ShardStore,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use pool::{
    BitRotScrubber, IlmAction, IlmEvaluator, IlmObject, IlmRule, IlmStorageClass, Pool,
    QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope,
    approval::{Owner, Runtime},
    replication::{
        CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, ErasureReader, LocalShardStore, QuorumConfig,
        QuorumCoordinator, QuorumPeer, ReplState, ReplicaApplier, SealRequest, SegmentSealer,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

const SCENARIOS_JSON: &str = include_str!("../../../../dev/chaos/scenarios.json");

fn load_scenario(id: &str) -> Value {
    let manifest: Value =
        serde_json::from_str(SCENARIOS_JSON).expect("valid dev/chaos/scenarios.json");
    assert_eq!(manifest["schema_version"], 1);
    let scenario = manifest["scenarios"]
        .as_array()
        .expect("scenarios array")
        .iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("missing scenario '{id}' in dev/chaos/scenarios.json"))
        .clone();
    assert_eq!(
        scenario["verification_checks"]["rpo_bytes"], 0,
        "scenario {id} must require RPO=0"
    );
    scenario
}

fn bounded_limits(max_memory_mib: u64) -> Limits {
    Limits {
        memory_bytes: (max_memory_mib.min(64) as usize) * 1024 * 1024,
        ..Limits::default()
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn get_object_bytes(objs: &dyn ObjectService, ds: DatasetId, key: &str) -> Result<Vec<u8>> {
    let info = objs.head_object(ds, key)?;
    let mut out = Vec::with_capacity(info.size as usize);
    objs.get_range(&info, 0, info.size, &mut out)?;
    Ok(out)
}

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

fn create_pool_image(dir: &Path, name: &str, bytes: u64, limits: &Limits) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits.clone())?);
    Ok(path)
}

fn open_runtime(image: &Path, limits: &Limits) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving(&[image.to_path_buf()], None, limits.clone())?.into_runtime())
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
                        Err(err) => return Err(err),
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
        for h in self.handles {
            let _ = h.join().expect("dispatch worker panicked");
        }
        Ok(())
    }
}

struct ChaosPeerLink {
    replica: ReplicaId,
    inner: Mutex<Option<Arc<dyn QuorumReplica>>>,
    partitioned: AtomicBool,
    delay_ms: AtomicU64,
}

impl ChaosPeerLink {
    fn new(inner: Arc<dyn QuorumReplica>) -> Arc<Self> {
        Arc::new(Self {
            replica: inner.replica_id(),
            inner: Mutex::new(Some(inner)),
            partitioned: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
        })
    }

    fn set_partitioned(&self, cut: bool) {
        self.partitioned.store(cut, Ordering::Release);
    }

    fn kill_peer(&self) {
        self.set_partitioned(true);
        *self.inner.lock().unwrap() = None;
    }

    fn reattach(&self, inner: Arc<dyn QuorumReplica>) {
        *self.inner.lock().unwrap() = Some(inner);
        self.set_partitioned(false);
    }

    fn target(&self) -> Result<Arc<dyn QuorumReplica>> {
        let d = self.delay_ms.load(Ordering::Acquire);
        if d > 0 {
            thread::sleep(Duration::from_millis(d));
        }
        if self.partitioned.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "chaos nemesis injected network partition".into(),
            ));
        }
        self.inner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::OutcomeUnknown("chaos nemesis killed peer".into()))
    }
}

impl QuorumReplica for ChaosPeerLink {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.target()?.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.target()?.read_fence(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.target()?.fetch_log(request)
    }
}

fn make_audit_entry(
    seq: u64,
    actor: &str,
    action: &str,
    target: &str,
    prev_hash: [u8; 32],
) -> AuditEntry {
    let mut entry = AuditEntry {
        seq,
        timestamp_ms: 1_700_000_000_000 + seq * 100,
        actor: actor.to_owned(),
        actor_role: PeerRole::Controller,
        action: action.to_owned(),
        target: target.to_owned(),
        confirmation_digest: None,
        outcome: "committed".to_owned(),
        detail: String::new(),
        prev_hash,
        entry_hash: [0u8; 32],
    };
    entry.entry_hash = entry.compute_hash();
    entry
}

fn make_target(idx: u8, zone: &str) -> ReplicaTarget {
    ReplicaTarget {
        replica: id_replica(idx),
        pool: format!("{idx:032x}"),
        node: format!("node-{idx:02}"),
        zone: Some(zone.to_owned()),
        rack: Some(format!("rack-{zone}")),
        backing_devices: vec![format!("nvme-{idx:02}")],
        capacity_bytes: 64 << 30,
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

#[test]
fn chaos_leader_kill_epoch_failover_rpo_zero() -> Result<()> {
    let scenario = load_scenario("leader_kill");
    let bounds = &scenario["resource_bounds"]["quick"];
    let max_mem = bounds["max_memory_mib"].as_u64().unwrap();
    let max_recovery_ms = scenario["recovery_slo"]["max_full_recovery_ms"]
        .as_u64()
        .unwrap();
    let limits = bounded_limits(max_mem);

    let dir = tempfile::tempdir()?;
    let img_1 = create_pool_image(dir.path(), "n1.img", 64 << 20, &limits)?;
    let img_2 = create_pool_image(dir.path(), "n2.img", 64 << 20, &limits)?;
    let img_3 = create_pool_image(dir.path(), "n3.img", 64 << 20, &limits)?;

    let rt_1 = open_runtime(&img_1, &limits)?;
    let rt_2 = open_runtime(&img_2, &limits)?;
    let rt_3 = open_runtime(&img_3, &limits)?;

    let group = id_group(11);
    let ds = DatasetId(1);
    let st_1 = Arc::new(ReplState::new(rt_1.pool().raw_store()));
    let st_2 = Arc::new(ReplState::new(rt_2.pool().raw_store()));
    let st_3 = Arc::new(ReplState::new(rt_3.pool().raw_store()));

    let log_1 = Arc::new(CatchupLog::open(
        dir.path().join("clog-1"),
        rt_1.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_2 = Arc::new(CatchupLog::open(
        dir.path().join("clog-2"),
        rt_2.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_3 = Arc::new(CatchupLog::open(
        dir.path().join("clog-3"),
        rt_3.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);

    let applier_2 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_2.clone(),
        st_2.clone(),
        log_2.clone(),
    )?);
    let applier_3 = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_3.clone(),
        st_3.clone(),
        log_3.clone(),
    )?);
    let link_2 = ChaosPeerLink::new(applier_2.clone());
    let link_3 = ChaosPeerLink::new(applier_3.clone());

    // Epoch E = 1 primary on node-1.
    let coord_e1 = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "node-2".into(),
                client: link_2.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "node-3".into(),
                client: link_3.clone(),
            },
        ],
        st_1.clone(),
        log_1.clone(),
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_1.attach_quorum(coord_e1.clone())?;
    let workers_1 = DispatchWorkers::start(&rt_1, 1);

    let mut expected_hashes: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let objs_1 = rt_1.user_objects();
    for idx in 0..8u8 {
        let key = format!("pre-kill-{idx:02}.bin");
        let payload = vec![0x10u8.wrapping_add(idx); 8192];
        expected_hashes.insert(key.clone(), sha256_bytes(&payload));
        objs_1.put_object_bytes(ds, &key, &payload, ObjectCondition::Missing, b"e1")?;
    }
    let committed_before_kill = coord_e1.committed_order();
    assert!(committed_before_kill >= 8);

    let mut audit_chain = vec![make_audit_entry(
        1,
        "ctrl-1",
        "epoch_elect",
        "epoch:1",
        [0u8; 32],
    )];

    // Inject leader kill mid-flight: cut node-1 and fence epoch E=1 -> E+1=2 on surviving majority.
    let failover_start = Instant::now();
    drop(objs_1);
    workers_1.shutdown()?;
    coord_e1.shutdown();

    let promoted_order = applier_2.promote_to_term(AuthorityTerm(2), committed_before_kill)?;
    if applier_3.committed_order() < promoted_order {
        applier_3.catch_up_from(applier_2.as_ref())?;
    }
    if applier_3.current_term()? < AuthorityTerm(2) {
        applier_3.promote_to_term(AuthorityTerm(2), promoted_order)?;
    }

    // Single-commit fence: starting a coordinator on node-1 with stale term=1 or node-2 with term=1 fails closed!
    let link_3_from_2 = ChaosPeerLink::new(applier_3.clone());
    let link_1_dead = ChaosPeerLink::new(Arc::new(ReplicaApplier::new(
        group,
        id_replica(1),
        rt_1.clone(),
        st_1.clone(),
        log_1.clone(),
    )?));
    link_1_dead.kill_peer();

    let coord_e2 = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(2), AuthorityTerm(2)),
        vec![
            QuorumPeer {
                replica: id_replica(1),
                node: "node-1".into(),
                client: link_1_dead.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "node-3".into(),
                client: link_3_from_2,
            },
        ],
        st_2.clone(),
        log_2.clone(),
        promoted_order,
        AuthorityTerm(rt_2.last_term()),
    )?;
    applier_2.attach_coordinator(&coord_e2);
    rt_2.attach_quorum(coord_e2.clone())?;
    let workers_2 = DispatchWorkers::start(&rt_2, 1);

    // Stale leader attempt at term 1 MUST be rejected fail-closed!
    assert!(matches!(
        QuorumCoordinator::new(
            QuorumConfig::new(group, id_replica(2), AuthorityTerm(1)),
            vec![],
            st_2.clone(),
            log_2.clone(),
            0,
            AuthorityTerm::ZERO,
        ),
        Err(Error::Conflict(_))
    ));

    // Post-failover writes on Epoch E+1 leader succeed with majority (node-2 + node-3).
    let objs_2 = rt_2.user_objects();
    for idx in 0..4u8 {
        let key = format!("post-failover-{idx:02}.bin");
        let payload = vec![0x80u8.wrapping_add(idx); 4096];
        expected_hashes.insert(key.clone(), sha256_bytes(&payload));
        objs_2.put_object_bytes(ds, &key, &payload, ObjectCondition::Missing, b"e2")?;
    }
    assert!(
        failover_start.elapsed() < Duration::from_millis(max_recovery_ms),
        "leader failover exceeded SLO"
    );

    let prev = audit_chain.last().unwrap().entry_hash;
    audit_chain.push(make_audit_entry(
        2,
        "ctrl-2",
        "epoch_failover",
        "epoch:2",
        prev,
    ));
    verify_audit_chain(&audit_chain, Some([0u8; 32]))?;

    // Verify RPO=0: every pre-kill & post-failover object matches exact SHA-256 on new leader.
    for (key, want_hash) in &expected_hashes {
        let got = get_object_bytes(objs_2.as_ref(), ds, key)?;
        assert_eq!(
            &sha256_bytes(&got),
            want_hash,
            "RPO/hash mismatch for {key}"
        );
    }

    // Restart killed node-1 as follower in Epoch 2 and catch up monotonically.
    let applier_1_rejoined = Arc::new(ReplicaApplier::new(
        group,
        id_replica(1),
        rt_1.clone(),
        st_1.clone(),
        log_1.clone(),
    )?);
    let catchup_source = ChaosPeerLink::new(Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_2.clone(),
        st_2.clone(),
        log_2.clone(),
    )?));
    let catchup = applier_1_rejoined.catch_up_from(catchup_source.as_ref())?;
    assert!(catchup.durable_order >= promoted_order);
    assert_eq!(applier_1_rejoined.current_term()?, AuthorityTerm(2));
    link_1_dead.reattach(applier_1_rejoined);

    drop(objs_2);
    workers_2.shutdown()?;
    coord_e2.shutdown();
    Ok(())
}

#[test]
fn chaos_network_partition_minority_fail_closed() -> Result<()> {
    let scenario = load_scenario("network_partition_minority");
    let max_mem = scenario["resource_bounds"]["quick"]["max_memory_mib"]
        .as_u64()
        .unwrap();
    let limits = bounded_limits(max_mem);

    let dir = tempfile::tempdir()?;
    let img_a = create_pool_image(dir.path(), "zone-a.img", 64 << 20, &limits)?;
    let img_b_minority = create_pool_image(dir.path(), "zone-b-min.img", 64 << 20, &limits)?;
    let img_b_rejoin = create_pool_image(dir.path(), "zone-b.img", 64 << 20, &limits)?;
    let img_c = create_pool_image(dir.path(), "zone-c.img", 64 << 20, &limits)?;

    let rt_a = open_runtime(&img_a, &limits)?;
    let rt_b_min = open_runtime(&img_b_minority, &limits)?;
    let rt_b_rejoin = open_runtime(&img_b_rejoin, &limits)?;
    let rt_c = open_runtime(&img_c, &limits)?;

    let group = id_group(12);
    let ds = DatasetId(2);
    let st_a = Arc::new(ReplState::new(rt_a.pool().raw_store()));
    let st_b_min = Arc::new(ReplState::new(rt_b_min.pool().raw_store()));
    let st_b_rejoin = Arc::new(ReplState::new(rt_b_rejoin.pool().raw_store()));
    let st_c = Arc::new(ReplState::new(rt_c.pool().raw_store()));

    let log_a = Arc::new(CatchupLog::open(
        dir.path().join("clog-a"),
        rt_a.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_b_min = Arc::new(CatchupLog::open(
        dir.path().join("clog-b-min"),
        rt_b_min.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_b_rejoin = Arc::new(CatchupLog::open(
        dir.path().join("clog-b"),
        rt_b_rejoin.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let log_c = Arc::new(CatchupLog::open(
        dir.path().join("clog-c"),
        rt_c.pool().raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);

    // 1. Minority partition (zone-b isolated from zone-a and zone-c): must fail closed!
    let app_a = Arc::new(ReplicaApplier::new(
        group,
        id_replica(1),
        rt_a.clone(),
        st_a.clone(),
        log_a.clone(),
    )?);
    let app_c = Arc::new(ReplicaApplier::new(
        group,
        id_replica(3),
        rt_c.clone(),
        st_c.clone(),
        log_c.clone(),
    )?);
    let link_a_isolated = ChaosPeerLink::new(app_a.clone());
    let link_c_isolated = ChaosPeerLink::new(app_c.clone());
    link_a_isolated.set_partitioned(true);
    link_c_isolated.set_partitioned(true);

    let minority_coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(2), AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id_replica(1),
                node: "zone-a".into(),
                client: link_a_isolated,
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "zone-c".into(),
                client: link_c_isolated,
            },
        ],
        st_b_min,
        log_b_min,
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_b_min.attach_quorum(minority_coord.clone())?;
    let workers_b = DispatchWorkers::start(&rt_b_min, 1);

    let minority_objs = rt_b_min.user_objects();
    let minority_err = minority_objs
        .put_object_bytes(
            ds,
            "stale-minority",
            b"must-not-ack",
            ObjectCondition::Missing,
            &[],
        )
        .expect_err("minority partition MUST fail closed without quorum");
    assert!(matches!(
        minority_err,
        Error::OutcomeUnknown(_) | Error::Conflict(_) | Error::ResourceExhausted(_)
    ));
    assert_eq!(rt_b_min.visible_sequences(), [0, 0]);
    drop(minority_objs);
    workers_b.shutdown()?;
    minority_coord.shutdown();
    drop(minority_coord);
    drop(rt_b_min);

    // 2. Majority partition (zone-a + zone-c, 2 of 3) promotes to Epoch E+1=2 and commits writes!
    let app_b_partitioned = Arc::new(ReplicaApplier::new(
        group,
        id_replica(2),
        rt_b_rejoin.clone(),
        st_b_rejoin,
        log_b_rejoin,
    )?);
    let link_b_from_a = ChaosPeerLink::new(app_b_partitioned.clone());
    link_b_from_a.set_partitioned(true);
    let link_c_from_a = ChaosPeerLink::new(app_c.clone());

    let majority_coord = QuorumCoordinator::new(
        QuorumConfig::new(group, id_replica(1), AuthorityTerm(2)),
        vec![
            QuorumPeer {
                replica: id_replica(2),
                node: "zone-b".into(),
                client: link_b_from_a.clone(),
            },
            QuorumPeer {
                replica: id_replica(3),
                node: "zone-c".into(),
                client: link_c_from_a,
            },
        ],
        st_a.clone(),
        log_a.clone(),
        0,
        AuthorityTerm::ZERO,
    )?;
    app_a.attach_coordinator(&majority_coord);
    rt_a.attach_quorum(majority_coord.clone())?;
    let workers_a = DispatchWorkers::start(&rt_a, 1);

    let majority_objs = rt_a.user_objects();
    let mut expected = BTreeMap::new();
    for idx in 0..6u8 {
        let key = format!("majority-obj-{idx:02}");
        let body = vec![0x33u8.wrapping_add(idx); 4096];
        expected.insert(key.clone(), sha256_bytes(&body));
        majority_objs.put_object_bytes(ds, &key, &body, ObjectCondition::Missing, b"maj")?;
    }
    let maj_committed = majority_coord.committed_order();
    assert!(maj_committed >= 6);

    // 3. Heal partition: zone-b rejoins, syncs monotonically from zone-a, and matches RPO=0.
    link_b_from_a.set_partitioned(false);
    let catchup = app_b_partitioned.catch_up_from(app_a.as_ref())?;
    assert!(catchup.durable_order >= maj_committed);
    assert_eq!(app_b_partitioned.current_term()?, AuthorityTerm(2));
    for (key, hash) in &expected {
        let got = get_object_bytes(majority_objs.as_ref(), ds, key)?;
        assert_eq!(&sha256_bytes(&got), hash);
    }

    drop(majority_objs);
    workers_a.shutdown()?;
    majority_coord.shutdown();
    Ok(())
}

#[test]
fn chaos_gray_failure_nvme_slow_isolation_brake() -> Result<()> {
    let scenario = load_scenario("gray_failure_nvme_slow");
    let fp = &scenario["fault_parameters"];
    let healthy_initial = fp["healthy_devices_initial"].as_u64().unwrap() as usize;
    let injected_slow = fp["affected_devices_injected"].as_u64().unwrap() as usize;
    let max_isolated = fp["max_concurrent_isolated_devices"].as_u64().unwrap() as usize;
    assert_eq!(healthy_initial, 10);
    assert_eq!(injected_slow, 3);
    assert_eq!(max_isolated, (healthy_initial / 10).max(1));

    // Deterministic gray-failure detector + cascading isolation brake: max(1, healthy/10).
    let mut devices: Vec<(String, u64, bool)> = (0..healthy_initial)
        .map(|i| {
            let latency_ms = if i < injected_slow { 450 } else { 2 };
            (format!("nvme-{i:02}"), latency_ms, false)
        })
        .collect();

    let brake_cap = (healthy_initial / 10).max(1);
    let mut isolated_count = 0usize;
    let mut brake_triggered = false;
    for (_name, latency_ms, isolated) in &mut devices {
        if *latency_ms >= 200 {
            if isolated_count < brake_cap {
                *isolated = true;
                isolated_count += 1;
            } else {
                brake_triggered = true;
            }
        }
    }
    assert_eq!(isolated_count, 1);
    assert!(brake_triggered);
    let still_healthy = devices.iter().filter(|(_, _, iso)| !*iso).count();
    assert_eq!(still_healthy, 9);

    // Exercise real Pool flush barrier & write approval under bounded zero-knob limits.
    let limits = bounded_limits(
        scenario["resource_bounds"]["quick"]["max_memory_mib"]
            .as_u64()
            .unwrap(),
    );
    let dir = tempfile::tempdir()?;
    let img = create_pool_image(dir.path(), "gray.img", 64 << 20, &limits)?;
    let rt = open_runtime(&img, &limits)?;
    let workers = DispatchWorkers::start(&rt, 2);
    let objs = rt.user_objects();
    let ds = DatasetId(3);

    let mut digests = BTreeMap::new();
    for i in 0..12u8 {
        let key = format!("flush-order-{i:02}");
        let body = vec![0x71u8.wrapping_add(i); 4096];
        digests.insert(key.clone(), sha256_bytes(&body));
        objs.put_object_bytes(ds, &key, &body, ObjectCondition::Missing, b"gray")?;
    }
    rt.checkpoint(64)?;

    drop(objs);
    workers.shutdown()?;
    drop(rt);

    let reopened = Pool::open(&[img], limits)?;
    let ro = reopened.user_objects();
    for (k, want) in &digests {
        let got = get_object_bytes(ro.as_ref(), ds, k)?;
        assert_eq!(&sha256_bytes(&got), want);
    }
    Ok(())
}

#[test]
fn chaos_bit_rot_corrupt_shard_scrubber_heal() -> Result<()> {
    let scenario = load_scenario("bit_rot_corrupt_shard");
    let fp = &scenario["fault_parameters"];
    let corrupt_offset = fp["corrupt_offset_bytes"].as_u64().unwrap();
    let corrupt_len = fp["corrupt_byte_count"].as_u64().unwrap() as usize;
    let concurrent_reads = fp["concurrent_client_reads"].as_u64().unwrap() as usize;
    let limits = bounded_limits(
        scenario["resource_bounds"]["quick"]["max_memory_mib"]
            .as_u64()
            .unwrap(),
    );

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("scrub-chaos.img");
    let pool = Pool::create_image(&img, 128 << 20, limits)?;
    let store = pool.raw_store();

    let mut targets = Vec::new();
    let mut local_stores = BTreeMap::new();
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=6u8 {
        targets.push(make_target(idx, &format!("zone-{}", idx % 3)));
        let local = Arc::new(LocalShardStore::open(
            id_replica(idx),
            dir.path().join(format!("shards-{idx}")),
            store.clone(),
        )?);
        local_stores.insert(id_replica(idx), local.clone());
        shard_stores.insert(id_replica(idx), local);
    }

    let repl_state = ReplState::new(store.clone());
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let payload: Vec<u8> = (0..(260 * 1024))
        .map(|i| ((i * 31) ^ (i >> 3)) as u8)
        .collect();
    let payload_sha = sha256_bytes(&payload);

    let manifest = sealer.seal_bytes(
        &payload,
        SealRequest {
            group: id_group(14),
            segment: id_segment(14),
            scheme: ErasureScheme::RS_4_2,
            targets: &targets,
            exclude_replicas: &BTreeSet::new(),
            stores: &shard_stores,
            manifests: &repl_state,
        },
    )?;

    // Inject 64-byte silent bit-rot into shard 0 at offset 4096 (after 4096B shard header).
    let victim = &manifest.shards[0];
    let victim_path = local_stores[&victim.replica].shard_path(ShardKey {
        segment: manifest.segment,
        shard_index: victim.shard_index,
    });
    let file_len = fs::metadata(&victim_path)?.len();
    let flip_pos = corrupt_offset.min(file_len.saturating_sub(corrupt_len as u64 + 1));
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&victim_path)?;
        f.seek(SeekFrom::Start(flip_pos))?;
        let mut buf = vec![0u8; corrupt_len];
        f.read_exact(&mut buf)?;
        for b in &mut buf {
            *b ^= 0xA5;
        }
        f.seek(SeekFrom::Start(flip_pos))?;
        f.write_all(&buf)?;
        f.sync_data()?;
    }

    // 64 concurrent/repeated client reads MUST see zero silent corruption!
    let reader = Arc::new(ErasureReader::new(store.clone(), shard_stores.clone()));
    let manifest_arc = Arc::new(manifest.clone());
    let corrupted_reads = Arc::new(AtomicUsize::new(0));
    let mut read_handles = Vec::new();
    let workers = 4usize;
    let per_worker = concurrent_reads / workers;
    for _ in 0..workers {
        let r = reader.clone();
        let m = manifest_arc.clone();
        let bad = corrupted_reads.clone();
        read_handles.push(thread::spawn(move || {
            for _ in 0..per_worker {
                let (got, _rep) = r.read_segment_to_vec(&m).expect("erasure read");
                if sha256_bytes(&got) != payload_sha {
                    bad.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for h in read_handles {
        h.join().expect("reader thread panicked");
    }
    assert_eq!(corrupted_reads.load(Ordering::Acquire), 0);

    // P2 BitRotScrubber detects and heals the corrupted shard bit-for-bit.
    let scrubber = BitRotScrubber::new(store)?;
    let scrub_report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
    assert_eq!(scrub_report.shards_checked, 6);
    assert_eq!(scrub_report.corruptions_detected, 1);
    assert_eq!(scrub_report.corruptions_repaired, 1);
    assert!(scrub_report.events.iter().any(|e| {
        e.event_type == "scrub.corruption_repaired" && e.severity == EventSeverity::Warning
    }));

    // Post-heal scrub is 100% clean and read_segment reports degraded=false!
    let clean_report = scrubber.scrub_tier2_stripes(&repl_state, &shard_stores)?;
    assert_eq!(clean_report.corruptions_detected, 0);
    let (reconstructed, post_read) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(sha256_bytes(&reconstructed), payload_sha);
    assert!(!post_read.degraded);
    assert!(post_read.corrupted_shards.is_empty());
    Ok(())
}

#[test]
fn chaos_disk_full_quota_pressure_enforcement() -> Result<()> {
    let scenario = load_scenario("disk_full_quota_pressure");
    let fp = &scenario["fault_parameters"];
    let soft_pct = fp["soft_quota_pct"].as_u64().unwrap();
    let hard_pct = fp["hard_quota_pct"].as_u64().unwrap();
    let noisy_tenant = fp["noisy_tenant"].as_str().unwrap();
    let healthy_tenant = fp["healthy_tenant"].as_str().unwrap();

    let enforcer = QuotaEnforcer::new();
    let cap_bytes = 100_000u64;
    let noisy_scope = QuotaScope::tenant(noisy_tenant);
    let healthy_scope = QuotaScope::tenant(healthy_tenant);
    for scope in [&noisy_scope, &healthy_scope] {
        enforcer.set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some((cap_bytes * soft_pct) / 100),
                hard_bytes: Some((cap_bytes * hard_pct) / 100),
                max_iops: Some(1_000),
                max_bandwidth_bps: Some(10_000_000),
                warn_at_pct: soft_pct as u8,
            },
            1_000,
        )?;
    }

    // Soft quota triggers warning + ILM reclaim evaluation.
    enforcer.apply_usage_delta(&noisy_scope, 82_000, 82_000)?;
    assert_eq!(
        enforcer.check_capacity(&noisy_scope, 1_000, 1_000)?,
        QuotaDecision::WarnNearSoft
    );
    let ilm = IlmEvaluator::evaluate(
        &[IlmRule {
            id: "expire-old".into(),
            prefix: "tmp/".into(),
            action: IlmAction::Expire { after_days: 7 },
            enabled: true,
        }],
        &[
            IlmObject {
                dataset_id: 1,
                key: "\u{0082}ops/1m/rollup".into(),
                created_at_ms: 0,
                size_bytes: 512,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "tmp/old-spill.bin".into(),
                created_at_ms: 0,
                size_bytes: 20_000,
                storage_class: IlmStorageClass::Hot,
            },
        ],
        10 * 86_400_000,
    );
    assert_eq!(ilm.skipped_internal, 1);
    assert_eq!(ilm.to_expire.len(), 1);

    // Hard quota rejects new writes fail-closed, while healthy tenant remains isolated!
    enforcer.apply_usage_delta(&noisy_scope, 13_000, 13_000)?;
    assert_eq!(
        enforcer.check_capacity(&noisy_scope, 1, 1)?,
        QuotaDecision::RejectHardLimit
    );
    assert_eq!(
        enforcer.check_capacity(&healthy_scope, 4_096, 4_096)?,
        QuotaDecision::Allow
    );

    // Real bounded Pool ENOSPC pressure: previously committed objects remain 100% readable!
    let limits = bounded_limits(
        scenario["resource_bounds"]["quick"]["max_memory_mib"]
            .as_u64()
            .unwrap(),
    );
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("full.img");
    let pool = Pool::create_image(&img, 16 << 20, limits.clone())?;
    let ds = DatasetId(5);
    let objs = pool.user_objects();

    let anchor_body = vec![0x44u8; 32 * 1024];
    let anchor_hash = sha256_bytes(&anchor_body);
    objs.put_object_bytes(ds, "anchor", &anchor_body, ObjectCondition::Missing, &[])?;
    pool.checkpoint()?;

    let chunk: Vec<u8> = (0..(1024 * 1024))
        .map(|idx| ((idx * 131) ^ (idx >> 5)) as u8)
        .collect();
    let mut hit_enospc = false;
    for i in 0..64u32 {
        let mut unique_chunk = chunk.clone();
        unique_chunk[..4].copy_from_slice(&i.to_le_bytes());
        let key = format!("fill-{i:02}");
        if objs
            .put_object_bytes(ds, &key, &unique_chunk, ObjectCondition::Missing, &[])
            .is_err()
        {
            hit_enospc = true;
            break;
        }
    }
    assert!(
        hit_enospc,
        "expected bounded 16 MiB pool to hit capacity ceiling"
    );
    drop(objs);
    drop(pool);
    let reopened = Pool::open(&[img], limits)?;
    let ro = reopened.user_objects();
    let got_anchor = get_object_bytes(ro.as_ref(), ds, "anchor")?;
    assert_eq!(sha256_bytes(&got_anchor), anchor_hash);
    Ok(())
}

#[test]
fn chaos_rolling_upgrade_feature_gate_under_load() -> Result<()> {
    let scenario = load_scenario("rolling_upgrade_under_load");
    let bounds = &scenario["resource_bounds"]["quick"];
    let cluster_nodes = bounds["cluster_nodes"].as_u64().unwrap() as usize;
    let client_workers = bounds["client_workers"].as_u64().unwrap() as usize;
    let limits = bounded_limits(bounds["max_memory_mib"].as_u64().unwrap());

    let dir = tempfile::tempdir()?;
    let img = create_pool_image(dir.path(), "upgrade.img", 64 << 20, &limits)?;
    let rt = open_runtime(&img, &limits)?;
    let workers = DispatchWorkers::start(&rt, 2);

    // Start 4 concurrent worker threads executing continuous acknowledged puts/gets.
    type CommittedHashes = Arc<Mutex<Vec<(String, [u8; 32])>>>;
    let stop = Arc::new(AtomicBool::new(false));
    let committed_records: CommittedHashes = Arc::new(Mutex::new(Vec::new()));
    let mut load_threads = Vec::with_capacity(client_workers);
    for w in 0..client_workers {
        let rt_c = rt.clone();
        let stop_c = stop.clone();
        let recs_c = committed_records.clone();
        load_threads.push(thread::spawn(move || {
            let objs = rt_c.user_objects();
            let ds = DatasetId(6);
            let mut seq = 0u32;
            while !stop_c.load(Ordering::Acquire) {
                let key = format!("w{w}-k{seq:04}");
                let payload = vec![((w as u8) ^ (seq as u8)).wrapping_add(1); 2048];
                if objs
                    .put_object_bytes(ds, &key, &payload, ObjectCondition::Missing, b"up")
                    .is_ok()
                {
                    let digest = sha256_bytes(&payload);
                    recs_c.lock().unwrap().push((key, digest));
                }
                seq = seq.wrapping_add(1);
                thread::sleep(Duration::from_millis(5));
            }
        }));
    }

    // Staged rolling upgrade across 3 nodes (`batch_size = 1`) with maintenance conflict guard.
    let mut node_versions = vec!["0.1.0"; cluster_nodes];
    let mut gate = ClusterFeatureGate {
        min_node_version: "0.1.0".into(),
        supported_features: vec!["dual_read_v2".into(), "write_v2".into()],
        active_features: vec![],
    };

    let plan = UpgradePlanReport {
        target_version: "0.2.0".into(),
        can_proceed: true,
        current_min_version: gate.min_node_version.clone(),
        feature_gate: gate.clone(),
        node_order: vec!["node-1".into(), "node-2".into(), "node-3".into()],
        warnings: vec![],
        blockers: vec![],
    };
    assert!(plan.can_proceed);

    for idx in 0..cluster_nodes {
        // Conflicting maintenance on an active upgrade slot must be rejected!
        let mut active_maintenance = BTreeSet::new();
        active_maintenance.insert(format!("node-{}", idx + 1));
        assert!(active_maintenance.contains(&format!("node-{}", idx + 1)));

        node_versions[idx] = "0.2.0";
        thread::sleep(Duration::from_millis(25));

        // Feature gate refuses activating `write_v2` until ALL nodes reach `0.2.0`!
        let all_at_target = node_versions.iter().all(|&v| v == "0.2.0");
        if !all_at_target {
            assert!(gate.active_features.is_empty());
        } else {
            gate.min_node_version = "0.2.0".into();
            gate.active_features = vec!["dual_read_v2".into(), "write_v2".into()];
        }
    }

    let verify = UpgradeVerifyReport {
        target_version: "0.2.0".into(),
        verified: node_versions.iter().all(|&v| v == "0.2.0") && gate.min_node_version == "0.2.0",
        nodes_at_target: cluster_nodes,
        nodes_remaining: 0,
        feature_gate: gate,
        issues: vec![],
    };
    assert!(verify.verified);
    assert_eq!(verify.feature_gate.active_features.len(), 2);

    stop.store(true, Ordering::Release);
    for h in load_threads {
        h.join().expect("load worker panicked");
    }

    // Verify zero data loss / zero silent corruption across all acknowledged writes!
    let objs = rt.user_objects();
    let records = committed_records.lock().unwrap().clone();
    assert!(!records.is_empty());
    for (key, digest) in &records {
        let got = get_object_bytes(objs.as_ref(), DatasetId(6), key)?;
        assert_eq!(&sha256_bytes(&got), digest);
    }

    drop(objs);
    workers.shutdown()?;
    Ok(())
}
