use contracts::{
    ObjectService,
    agent::{AgentAdmin, MaintenanceKind, NodeState},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    controller::{AgentRecord, ClusterMapEpoch},
    replication::{
        AuthorityTerm, ErasureScheme, ReconcilePolicy, ReplicaGroupId, ReplicaId, ReplicaRole,
    },
    routing::{OwnerEpoch, ShardId},
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{
        BlockConfig, EcSettings, GcSettings, MemoryLimits, MicroStoreDiskSettings,
        ReplicationConfig, ReplicationPeer, ReplicationRole, StorageSettings,
    },
    lifecycle::{AsyncPromotionReporter, GroupPromotionOutcome, promote_groups_parallel},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::{MediaClass, TierRole};
use pool::{DiskSpec, Pool};
use std::{
    collections::BTreeMap,
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};
use transport::{AgentClient, ClientConfig, ObjectClient};

const TEST_TOKEN: &str = "wave2c-agent-integration-token-32b!";
const WRITER_HEX: &str = "11111111111111111111111111111111";
const WRITER_ID: [u8; 16] = [0x11; 16];

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap()
}

fn id_replica(group_byte: u8, idx: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[0] = group_byte;
    b[15] = idx;
    ReplicaId(b)
}

fn id_group(group_byte: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[0] = group_byte;
    b[15] = group_byte;
    ReplicaGroupId(b)
}

fn small_limits() -> volume::Limits {
    volume::Limits::for_memory_budget(32 << 20).unwrap()
}

#[test]
fn agent_microstore_multi_disk_scaling_and_live_hot_add() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let primary_img = dir.path().join("primary.img");
    drop(Pool::create_image(&primary_img, 32 << 20, small_limits())?);

    let cfg = AgentConfig {
        node_id: "agent-ms-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![primary_img],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: None,
        heartbeat_interval_ms: 1_000,
        limits: MemoryLimits {
            memory_bytes: Some(32 << 20),
            ..MemoryLimits::default()
        },
        storage: StorageSettings {
            media_class: MediaClass::Nvme,
            nvme_shards_per_disk: 3,
            ssd_shards_per_disk: 2,
            microstore_shards_enabled: true,
            microstore_disks: vec![
                MicroStoreDiskSettings {
                    disk_id: "hdd-0".into(),
                    control_path: dir.path().join("hdd0.img"),
                    devices: Vec::new(),
                    media_class: MediaClass::Hdd,
                    shards_override: Some(4), // HDD ALWAYS stays 1 shard!
                },
                MicroStoreDiskSettings {
                    disk_id: "nvme-0".into(),
                    control_path: dir.path().join("nvme0"),
                    devices: Vec::new(),
                    media_class: MediaClass::Nvme,
                    shards_override: None, // Uses nvme_shards_per_disk = 3
                },
            ],
            zone: Some("zone-a".into()),
            tier_role: Some(TierRole::Hot),
            labels: BTreeMap::from([("tier".into(), "nvme".into())]),
            primary_affinity: Some(90),
            ..StorageSettings::default()
        },
        gc: GcSettings {
            interval_secs: 0,
            scrub_interval_secs: 0,
            ..GcSettings::default()
        },
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 10,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(TEST_TOKEN.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: false,
        shares_enabled: false,
        buckets: BTreeMap::new(),
        nfs_root: None,
        block: None,
        replication: None,
    };

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router().expect("microstore router active");
    assert_eq!(router.shards().len(), 4); // 1 HDD + 3 NVMe shards

    let s_key = node.microstore_shard_for_key(b"user-key-alpha").unwrap();
    let s_ds = node.microstore_shard_for_dataset(DatasetId(42)).unwrap();
    assert_eq!(
        s_key.shard_id,
        router.shard_for_key(b"user-key-alpha").shard_id
    );
    assert_eq!(
        s_ds.shard_id,
        router.shard_for_dataset(DatasetId(42)).shard_id
    );

    // Live hot-add of a second NVMe disk creates 3 more shards without restarting!
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "nvme-1".into(),
        control_path: dir.path().join("nvme1"),
        devices: Vec::new(),
        media_class: MediaClass::Nvme,
        shards_override: None,
    })?;
    assert_eq!(added.len(), 3);
    assert_eq!(router.shards().len(), 7);

    node.shutdown()?;
    Ok(())
}

#[test]
fn agent_maintenance_tracker_publishes_active_kinds_and_runs_p2_scrubber() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("scrub.img");
    drop(Pool::create_image(&image, 32 << 20, small_limits())?);

    let cfg = AgentConfig {
        node_id: "agent-scrub-1".into(),
        rack: "rack-a".into(),
        replica_id: None,
        devices: vec![image],
        approval_directory: None,
        expected_pool_id: None,
        rpc_bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        advertise_addr: None,
        metrics_bind: None,
        heartbeat_interval_ms: 1_000,
        limits: MemoryLimits {
            memory_bytes: Some(32 << 20),
            ..MemoryLimits::default()
        },
        storage: StorageSettings::default(),
        gc: GcSettings {
            interval_secs: 0,
            scrub_interval_secs: 1, // Spawns `gamja-scrubber` under TaskSupervisor
            ..GcSettings::default()
        },
        ec: EcSettings::default(),
        max_blocking_workers: 2,
        drain_timeout_seconds: 10,
        join_candidates: Vec::new(),
        cluster: None,
        tls_dir: None,
        token: Some(TEST_TOKEN.into()),
        token_file: None,
        allow_console_admin: true,
        buckets_enabled: true,
        shares_enabled: false,
        buckets: BTreeMap::from([("data".into(), 10)]),
        nfs_root: None,
        block: None,
        replication: None,
    };

    let node = AgentNode::start(cfg)?;
    let objects = ObjectClient::with_config(ClientConfig::new(node.rpc_addr(), TEST_TOKEN), 1)?
        .with_scope("user")?;
    objects.put_object_bytes(
        DatasetId(10),
        "blob-1",
        b"payload-for-p2-scrubber",
        ObjectCondition::Missing,
        b"",
    )?;

    let admin = AgentClient::with_config(ClientConfig::new(node.rpc_addr(), TEST_TOKEN))?;
    {
        let _guard_scrub = node.maintenance_tracker().enter(MaintenanceKind::Scrub);
        let _guard_vec = node
            .maintenance_tracker()
            .enter(MaintenanceKind::VectorCompact);
        let status = admin.status()?;
        assert!(
            status
                .in_flight_maintenance
                .contains(&MaintenanceKind::Scrub)
        );
        assert!(
            status
                .in_flight_maintenance
                .contains(&MaintenanceKind::VectorCompact)
        );
    }
    assert!(admin.status()?.in_flight_maintenance.is_empty());

    let report = node.trigger_scrub()?;
    assert!(report.corruptions_detected == 0);
    assert!(
        report
            .events
            .iter()
            .any(|ev| ev.event_type == "scrub.pass_completed")
    );

    node.shutdown()?;
    Ok(())
}

fn spawn_group_nodes(base: &Path, group_byte: u8) -> Vec<(ReplicaId, SocketAddr, AgentNode)> {
    let addrs = [
        free_loopback_addr(),
        free_loopback_addr(),
        free_loopback_addr(),
    ];
    let mut nodes = Vec::with_capacity(3);
    for idx in 1u8..=3u8 {
        let root = base.join(format!("g{group_byte}-n{idx}"));
        fs::create_dir_all(&root).unwrap();
        let image = root.join("pool.img");
        {
            let pool = Pool::create_image(&image, 32 << 20, small_limits()).unwrap();
            let blk = pool.block_owner(ShardId(1));
            let vol = VolumeId([group_byte; 16]);
            blk.create(vol, OwnerEpoch(1), (16 * SECTOR_BYTES) as u64)
                .unwrap();
            blk.grant(
                vol,
                OwnerEpoch(1),
                Attachment {
                    generation: 1,
                    writer: WRITER_ID,
                },
            )
            .unwrap();
        }
        let peers: Vec<ReplicationPeer> = (1u8..=3u8)
            .filter(|&p| p != idx)
            .map(|p| ReplicationPeer {
                replica_id: id_replica(group_byte, p),
                node: format!("g{group_byte}-node-{p}"),
                rack: Some(format!("rack-{p}")),
                pool: None,
                address: addrs[(p - 1) as usize],
                quorum: true,
                backing_devices: Vec::new(),
                capacity_bytes: 100 << 30,
                unavailable_bytes: 0,
                weight: 1,
                draining: false,
                unhealthy: false,
            })
            .collect();
        let cfg = AgentConfig {
            node_id: format!("g{group_byte}-node-{idx}"),
            rack: format!("rack-{idx}"),
            replica_id: Some(id_replica(group_byte, idx)),
            devices: vec![image],
            approval_directory: None,
            expected_pool_id: None,
            rpc_bind: addrs[(idx - 1) as usize],
            advertise_addr: None,
            metrics_bind: None,
            heartbeat_interval_ms: 5_000,
            limits: MemoryLimits {
                memory_bytes: Some(32 << 20),
                ..MemoryLimits::default()
            },
            storage: StorageSettings::default(),
            gc: GcSettings {
                interval_secs: 0,
                scrub_interval_secs: 0,
                ..GcSettings::default()
            },
            ec: EcSettings {
                auto_seal_enabled: false,
                auto_seal_interval_secs: 0,
                orphan_scrub_interval_secs: 0,
                ..EcSettings::default()
            },
            max_blocking_workers: 2,
            drain_timeout_seconds: 10,
            join_candidates: Vec::new(),
            cluster: None,
            tls_dir: None,
            token: Some(TEST_TOKEN.into()),
            token_file: None,
            allow_console_admin: true,
            buckets_enabled: false,
            shares_enabled: false,
            buckets: BTreeMap::new(),
            nfs_root: None,
            block: Some(BlockConfig {
                shard: 1,
                local_writer: Some(WRITER_HEX.into()),
                admin_identity: None,
                cold: None,
                standalone_attachment_recovery: false,
            }),
            replication: Some(ReplicationConfig {
                replica_id: id_replica(group_byte, idx),
                group_id: id_group(group_byte),
                role: if idx == 1 {
                    ReplicationRole::Primary
                } else {
                    ReplicationRole::Follower
                },
                term: 1,
                shard_directory: root.join("shards"),
                catchup_directory: root.join("catchup"),
                max_catchup_bytes: 16 << 20,
                rpc_timeout_ms: 1_000,
                backing_devices: Vec::new(),
                peers,
                erasure: ErasureScheme::RS_2_1,
                reconcile: ReconcilePolicy {
                    grace_window_secs: 0,
                    sweep_interval_ms: 0,
                    verify_checksums_on_scrub: false,
                    ..ReconcilePolicy::default()
                },
            }),
        };
        let node = AgentNode::start(cfg).unwrap();
        nodes.push((id_replica(group_byte, idx), node.rpc_addr(), node));
    }
    nodes
}

#[test]
fn agent_parallel_rpo_zero_quorum_promotion_across_groups_with_stale_primary_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut g1 = spawn_group_nodes(dir.path(), 1);
    let mut g2 = spawn_group_nodes(dir.path(), 2);

    // Commit writes on Primary of both groups (replicated to surviving followers).
    for (group_byte, nodes) in [(1u8, &g1), (2u8, &g2)] {
        let client =
            transport::BlockClient::with_config(ClientConfig::new(nodes[0].1, TEST_TOKEN))?;
        let access = Access {
            volume: VolumeId([group_byte; 16]),
            shard: ShardId(1),
            owner_epoch: OwnerEpoch(1),
            attachment: Attachment {
                generation: 1,
                writer: WRITER_ID,
            },
        };
        let payload = vec![0xA5; SECTOR_BYTES];
        client.write(access, 0, &payload)?;
        client.write(access, SECTOR_BYTES as u64, &payload)?;
        client.flush(access)?;
    }

    // Wait briefly so followers apply replicated batches to durable order >= 2.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        let g1_ok = g1[1..]
            .iter()
            .all(|(_, _, n)| n.agent_admin().status().unwrap().applied_order >= 2);
        let g2_ok = g2[1..]
            .iter()
            .all(|(_, _, n)| n.agent_admin().status().unwrap().applied_order >= 2);
        if g1_ok && g2_ok {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let old_primary_g1 = g1.remove(0).2;
    let old_primary_g2 = g2.remove(0).2;
    let old_rep_g1 = old_primary_g1.replica_id();
    let old_rep_g2 = old_primary_g2.replica_id();
    let old_g1_addr = old_primary_g1.rpc_addr();

    // Shut down old primary of Group 2 completely; keep old primary of Group 1 alive temporarily
    // as a stale/partitioned primary to test immediate stale-write rejection on epoch E+1!
    old_primary_g2.shutdown()?;

    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 10,
        min_term: 2,
        agents: vec![
            AgentRecord {
                replica_id: old_rep_g1,
                pool_id: "01".repeat(16),
                node_id: "g1-node-1".into(),
                rack: "rack-1".into(),
                rpc_addr: old_g1_addr.to_string(),
                metrics_addr: None,
                role: ReplicaRole::Primary,
                node_state: NodeState::Fenced,
                last_heartbeat_ms: 1_000,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: BTreeMap::new(),
                primary_affinity: None,
            },
            AgentRecord {
                replica_id: old_rep_g2,
                pool_id: "02".repeat(16),
                node_id: "g2-node-1".into(),
                rack: "rack-1".into(),
                rpc_addr: "127.0.0.1:7000".into(),
                metrics_addr: None,
                role: ReplicaRole::Primary,
                node_state: NodeState::Fenced,
                last_heartbeat_ms: 1_000,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: BTreeMap::new(),
                primary_affinity: None,
            },
        ],
        unavailable_replicas: vec![old_rep_g1, old_rep_g2],
    };

    // Stale old Primary of Group 1 receives ClusterMapEpoch(min_term = 2) -> immediately fences!
    let old_res = old_primary_g1
        .replication_cluster()
        .unwrap()
        .promote_from_cluster_epoch(&epoch)?;
    assert!(old_res.is_none());
    let stale_client =
        transport::BlockClient::with_config(ClientConfig::new(old_g1_addr, TEST_TOKEN))?;
    let stale_write = stale_client.write(
        Access {
            volume: VolumeId([1; 16]),
            shard: ShardId(1),
            owner_epoch: OwnerEpoch(1),
            attachment: Attachment {
                generation: 1,
                writer: WRITER_ID,
            },
        },
        (2 * SECTOR_BYTES) as u64,
        &vec![0x5A; SECTOR_BYTES],
    );
    assert!(
        matches!(stale_write, Err(Error::Conflict(_))),
        "stale primary must reject writes once min_term = 2 takes effect: {stale_write:?}"
    );
    old_primary_g1.shutdown()?;

    // Surviving followers of Group 1 and Group 2 execute parallel RPO=0 quorum promotion
    // simultaneously across all 4 surviving nodes!
    let clusters_batch_a: Vec<Arc<_>> = vec![
        g1[0].2.replication_cluster().unwrap().clone(),
        g2[0].2.replication_cluster().unwrap().clone(),
    ];
    let clusters_batch_b: Vec<Arc<_>> = vec![
        g1[1].2.replication_cluster().unwrap().clone(),
        g2[1].2.replication_cluster().unwrap().clone(),
    ];

    let (rep_a, rep_b) = thread::scope(|scope| {
        let ha = scope.spawn(|| promote_groups_parallel(&clusters_batch_a, &epoch));
        let hb = scope.spawn(|| promote_groups_parallel(&clusters_batch_b, &epoch));
        (ha.join().unwrap(), hb.join().unwrap())
    });

    assert!(
        rep_a.failures.is_empty(),
        "failures A: {:?}",
        rep_a.failures
    );
    assert!(
        rep_b.failures.is_empty(),
        "failures B: {:?}",
        rep_b.failures
    );

    // Combine outcomes per group: strictly 1 Primary (0% split-brain!) and RPO=0 preserved!
    let all_outcomes: Vec<GroupPromotionOutcome> = rep_a
        .outcomes
        .iter()
        .chain(&rep_b.outcomes)
        .cloned()
        .collect();
    for gbyte in [1u8, 2u8] {
        let gid = id_group(gbyte);
        let group_outcomes: Vec<&GroupPromotionOutcome> =
            all_outcomes.iter().filter(|o| o.group_id == gid).collect();
        assert_eq!(group_outcomes.len(), 2);
        let promoted_count = group_outcomes.iter().filter(|o| o.promoted_locally).count();
        assert_eq!(
            promoted_count, 1,
            "expected zero split-brain for group {gbyte}"
        );
        for outcome in &group_outcomes {
            assert_eq!(outcome.new_term, AuthorityTerm(2));
            assert!(outcome.durable_order >= 2, "RPO=0 order lost");
        }
    }

    // Prepare async batch promotion report off P0 path.
    let reporter = AsyncPromotionReporter::new();
    let h = reporter.submit_async(rep_a);
    h.join().unwrap();
    let drained = reporter.drain_reports();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].epoch, 2);

    // Verify the newly promoted Primary of Group 1 accepts new writes at term 2 + RPO=0 reads!
    let new_primary_addr = g1
        .iter()
        .find(|(_, _, n)| n.agent_admin().status().unwrap().role == ReplicaRole::Primary)
        .map(|(_, addr, _)| *addr)
        .expect("Group 1 must have a promoted Primary");
    let new_client =
        transport::BlockClient::with_config(ClientConfig::new(new_primary_addr, TEST_TOKEN))?;
    let access = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: WRITER_ID,
        },
    };
    let mut read_back = vec![0u8; SECTOR_BYTES];
    new_client.read(access, 0, &mut read_back)?;
    assert_eq!(read_back, vec![0xA5; SECTOR_BYTES]);
    new_client.write(access, (2 * SECTOR_BYTES) as u64, &vec![0x7E; SECTOR_BYTES])?;
    new_client.flush(access)?;

    for (_, _, n) in g1.into_iter().chain(g2) {
        n.shutdown()?;
    }
    Ok(())
}
