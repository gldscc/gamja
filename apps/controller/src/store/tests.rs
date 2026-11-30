use super::{
    AgentRoleUpdate, COMMAND_MUTATION_TAG, ControllerCommand, ControllerStore,
    MAX_CATCHUP_LOG_BYTES, catchup::CatchupLog, snapshot::build_snapshot_from_db,
};
use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use bytes::Bytes;
use contracts::{
    agent::{AgentStatus, DiskGcStats, ElasticMemoryStats, NodeState, StoreActivity},
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    replication::{
        AuthorityTerm, FetchLogRequest, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicatedBatch,
        ReplicatedEntry,
    },
};
use model::{ChunkId, Error};
use std::{
    fs,
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use tempfile::tempdir;
use transport::control::{Owner, Placement};

fn sample_batch(order: u64, term: u64, payload_len: usize) -> ReplicatedBatch {
    let payload = Bytes::from(vec![b'x'; payload_len]);
    let payload_hash = ChunkId::from_bytes(&payload);
    let prev_order = order.saturating_sub(1);
    let prev_term = if prev_order == 0 {
        AuthorityTerm::ZERO
    } else {
        AuthorityTerm(term)
    };
    let batch = ReplicatedBatch {
        group: ReplicaGroupId([7; 16]),
        term: AuthorityTerm(term),
        leader: ReplicaId([1; 16]),
        prev_order,
        prev_term,
        leader_commit: prev_order,
        entries: vec![ReplicatedEntry {
            order,
            epoch: term,
            origin_incarnation: [1; 16],
            origin_sequence: order,
            mutation: COMMAND_MUTATION_TAG.to_vec(),
            payload,
            payload_hash,
        }],
    };
    batch.validate().expect("valid sample batch");
    batch
}

fn sample_agent(id: u8, role: ReplicaRole, group_id: Option<ReplicaGroupId>) -> AgentRecord {
    AgentRecord {
        replica_id: ReplicaId([id; 16]),
        pool_id: "pool-a".into(),
        node_id: format!("node-{id}"),
        rack: "rack-1".into(),
        rpc_addr: format!("127.0.0.1:700{id}"),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 100,
        last_status: Some(AgentStatus {
            replica_id: ReplicaId([id; 16]),
            pool_id: "pool-a".into(),
            node_id: format!("node-{id}"),
            rack: "rack-1".into(),
            node_state: NodeState::Active,
            role,
            group_id,
            last_term: AuthorityTerm(1),
            last_order: 1,
            committed_order: 1,
            applied_order: 1,
            generation: 1,
            uptime_secs: 1,
            version: "0.1.0".into(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: format!("127.0.0.1:700{id}"),
            metrics_addr: None,
            in_flight_maintenance: Vec::new(),
        }),
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

fn sample_audit(ts: u64, action: &str) -> AuditInput {
    AuditInput {
        timestamp_ms: ts,
        actor: "test".into(),
        actor_role: PeerRole::CliAdmin,
        action: action.into(),
        target: "target".into(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: "detail".into(),
    }
}

fn sample_owner() -> Owner {
    Owner {
        pool: [0x11; 16],
        address: "127.0.0.1:7100".parse().expect("socket addr"),
        epoch: 1,
        dataset: 42,
        start: "a".into(),
        end: Some("z".into()),
    }
}

fn sample_placement() -> Placement {
    Placement {
        gateway_pool: [0x33; 16],
        shard: 7,
        owner: sample_owner(),
    }
}

fn apply_cmd(store: &ControllerStore, cmd: ControllerCommand) {
    let batch = store
        .stage_leader_batch(AuthorityTerm(1), &cmd)
        .expect("stage");
    store
        .apply_committed_up_to(batch.last_order())
        .expect("apply");
}

#[test]
fn catchup_log_persists_appends_truncates_compacts_and_reopens() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("catchup.log");
    let mut log = CatchupLog::open(path.clone()).expect("open");

    // Append multiple batches via persistent handle, then truncate and append again
    // to verify handle invalidation across rewrite_file rename.
    log.append(sample_batch(1, 1, 64), 1).expect("append 1");
    assert!(log.append_file.is_some());
    log.append(sample_batch(2, 1, 64), 1).expect("append 2");
    log.append(sample_batch(3, 1, 64), 1).expect("append 3");
    log.truncate_from(2, 1).expect("truncate uncommitted");
    assert!(log.append_file.is_none());
    log.append(sample_batch(2, 2, 64), 1)
        .expect("append 2 term 2");
    assert!(log.append_file.is_some());

    let reopened = CatchupLog::open(path.clone()).expect("reopen after truncate");
    assert_eq!(reopened.batches.len(), 2);
    assert_eq!(reopened.get(2).expect("batch 2").term, AuthorityTerm(2));
    assert_eq!(
        reopened.approx_bytes,
        fs::metadata(&path).unwrap().len() as usize
    );

    // Trigger compaction past MAX_CATCHUP_LOG_BYTES and verify pre-encoded eviction + append.
    let mut log = reopened;
    for ord in 3..=9 {
        log.append(sample_batch(ord, 2, 700 * 1024), ord - 1)
            .expect("append large batch");
    }
    assert!(log.approx_bytes <= MAX_CATCHUP_LOG_BYTES);
    log.append(sample_batch(10, 2, 128), 9)
        .expect("append after compaction");

    let reopened2 = CatchupLog::open(path.clone()).expect("reopen after compact");
    assert!(reopened2.get(1).is_none());
    assert!(reopened2.get(10).is_some());
    assert_eq!(
        reopened2.approx_bytes,
        fs::metadata(&path).unwrap().len() as usize
    );
}

#[test]
fn store_dedups_follower_before_primary_and_decodes_borrowed_kv() {
    let dir = tempdir().expect("tempdir");
    let gid = ReplicaGroupId([9; 16]);
    let group_id = ReplicaGroupId([10; 16]);
    let primary_id = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), gid, primary_id).expect("open store");

    for id in [2u8, 3u8, 1u8] {
        let role = if id == 1 {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        };
        apply_cmd(
            &store,
            ControllerCommand::UpsertAgent {
                record: Box::new(sample_agent(id, role, Some(group_id))),
            },
        );
    }

    let grp = store
        .find_replica_group(group_id)
        .expect("find group")
        .expect("group exists");
    assert_eq!(grp.members.len(), 3);
    assert_eq!(grp.leader_replica, primary_id);

    let token_id = [4u8; 16];
    apply_cmd(
        &store,
        ControllerCommand::IssueJoinToken {
            record: JoinTokenRecord {
                token_id,
                secret_hash: [5u8; 32],
                role: PeerRole::Agent,
                node_hint: None,
                created_by: "test".into(),
                created_at_ms: 1,
                expires_at_ms: 10_000,
                max_uses: 1,
                used_count: 0,
                revoked: false,
            },
            audit: sample_audit(1, "issue_join_token"),
        },
    );

    apply_cmd(
        &store,
        ControllerCommand::RevokeJoinToken {
            token_id,
            audit: sample_audit(2, "revoke_join_token"),
        },
    );
    assert!(
        store
            .get_join_token(&token_id)
            .expect("get token")
            .expect("token exists")
            .revoked
    );
}

#[test]
fn read_queries_complete_wait_free_while_writer_holds_lock_across_slow_wal_sync() {
    let dir = tempdir().expect("tempdir");
    let gid = ReplicaGroupId([9; 16]);
    let group_id = ReplicaGroupId([10; 16]);
    let primary_id = ReplicaId([1; 16]);
    let store = Arc::new(ControllerStore::open(dir.path(), gid, primary_id).expect("open store"));

    apply_cmd(
        &store,
        ControllerCommand::UpsertAgent {
            record: Box::new(sample_agent(1, ReplicaRole::Primary, Some(group_id))),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::RegisterOwner {
            owner: sample_owner(),
            audit: sample_audit(1, "register_owner"),
        },
    );
    let placement = sample_placement();
    apply_cmd(
        &store,
        ControllerCommand::CreatePlacement {
            placement: placement.clone(),
            audit: sample_audit(2, "create_placement"),
        },
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    {
        let mut guard = store.lock_inner().expect("lock inner");
        guard.log.sync_hook = Some(Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .expect("release rx lock")
                .recv_timeout(Duration::from_secs(5));
        }));
    }

    let writer_store = Arc::clone(&store);
    let writer = thread::spawn(move || {
        writer_store.stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::UpsertAgent {
                record: Box::new(sample_agent(2, ReplicaRole::Follower, Some(group_id))),
            },
        )
    });

    // Deterministically wait until writer holds `self.inner` inside simulated slow WAL `sync_all()`.
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("writer entered simulated slow sync_all");
    assert!(
        store.inner.try_lock().is_err(),
        "writer must hold inner mutex across slow WAL sync_all"
    );

    // Run all read queries on a helper thread with bounded timeout while writer is still stalled.
    let reader_store = Arc::clone(&store);
    let expected_placement = placement.clone();
    let (read_tx, read_rx) = mpsc::channel();
    thread::spawn(move || {
        let meta = reader_store.raft_meta();
        let cursor = reader_store.last_log_cursor();
        let agents = reader_store.list_agents().expect("list_agents");
        let by_node = reader_store
            .find_agent_by_node_id("node-1")
            .expect("find_agent_by_node_id");
        let by_rep = reader_store
            .find_agent_by_replica_id(primary_id)
            .expect("find_agent_by_replica_id");
        let groups = reader_store
            .list_replica_groups()
            .expect("list_replica_groups");
        let group = reader_store
            .find_replica_group(group_id)
            .expect("find_replica_group");
        let got_placement = reader_store
            .get_placement(
                expected_placement.gateway_pool,
                expected_placement.owner.dataset,
                expected_placement.shard,
            )
            .expect("get_placement");
        let placements = reader_store.list_placements().expect("list_placements");
        reader_store
            .authorize_placement(&expected_placement)
            .expect("authorize_placement");
        let _ = read_tx.send((
            meta,
            cursor,
            agents,
            by_node,
            by_rep,
            groups,
            group,
            got_placement,
            placements,
        ));
    });

    let (meta, cursor, agents, by_node, by_rep, groups, group, got_placement, placements) = read_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("wait-free reads must complete immediately without blocking on writer lock");

    assert_eq!(meta.applied_order, 3);
    assert_eq!(cursor, (3, AuthorityTerm(1)));
    assert_eq!(agents.len(), 1);
    assert_eq!(by_node.expect("node-1").replica_id, primary_id);
    assert_eq!(by_rep.expect("rep-1").node_id, "node-1");
    assert_eq!(groups.len(), 1);
    assert_eq!(group.expect("group").leader_replica, primary_id);
    assert_eq!(got_placement.as_deref(), Some(&placement));
    assert_eq!(placements.len(), 1);

    // Release simulated slow WAL sync_all and verify writer finishes and commits cleanly.
    release_tx.send(()).expect("release slow sync");
    let staged = writer.join().expect("writer join").expect("stage ok");
    assert_eq!(staged.last_order(), 4);
    assert_eq!(store.last_log_cursor(), (4, AuthorityTerm(1)));
    store
        .apply_committed_up_to(staged.last_order())
        .expect("apply staged");
    assert_eq!(store.list_agents().expect("list_agents").len(), 2);
}

#[test]
fn poisoned_inner_mutex_fails_closed_while_snapshot_reads_remain_available() {
    let dir = tempdir().expect("tempdir");
    let gid = ReplicaGroupId([9; 16]);
    let primary_id = ReplicaId([1; 16]);
    let store = Arc::new(ControllerStore::open(dir.path(), gid, primary_id).expect("open store"));

    apply_cmd(
        &store,
        ControllerCommand::UpsertAgent {
            record: Box::new(sample_agent(1, ReplicaRole::Primary, None)),
        },
    );

    let poison_target = Arc::clone(&store);
    let _ = thread::spawn(move || {
        let _guard = poison_target.inner.lock().expect("lock before panic");
        panic!("intentional poison");
    })
    .join();

    assert!(store.inner.is_poisoned());
    assert!(matches!(
        store.persist_term_and_vote(2, None),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        store.stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        store.rollback_uncommitted_from(2),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        store.apply_committed_up_to(2),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        store.handle_replicate_batch(&ReplicatedBatch {
            group: gid,
            term: AuthorityTerm(1),
            leader: primary_id,
            prev_order: 1,
            prev_term: AuthorityTerm(1),
            leader_commit: 1,
            entries: vec![sample_batch(2, 1, 16).entries.into_iter().next().unwrap()],
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        store.handle_fetch_log(FetchLogRequest {
            group: gid,
            requester: ReplicaId([2; 16]),
            min_term: AuthorityTerm(1),
            after_order: 0,
            max_entries: 8,
            max_bytes: 1024,
        }),
        Err(Error::OutcomeUnknown(_))
    ));
    let (earliest, batches, has_more) = store.fetch_batches_after(0, 8, 1024);
    assert_eq!(earliest, 0);
    assert!(batches.is_empty());
    assert!(!has_more);

    // Wait-free read snapshot stays readable despite poisoned writer mutex.
    assert_eq!(store.list_agents().expect("list_agents").len(), 1);
    assert_eq!(store.raft_meta().applied_order, 1);
}

#[test]
fn snapshot_matches_rebuilt_db_state_across_all_mutations() {
    let dir = tempdir().expect("tempdir");
    let gid = ReplicaGroupId([9; 16]);
    let group_id = ReplicaGroupId([10; 16]);
    let primary_id = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), gid, primary_id).expect("open store");

    store
        .persist_term_and_vote(1, Some(primary_id))
        .expect("term");
    apply_cmd(
        &store,
        ControllerCommand::InitCa {
            root: CaRootRecord {
                cluster_id: "cluster-1".into(),
                root_cert_pem: "pem".into(),
                root_key_pkcs8_der: vec![1, 2, 3],
                ski: [4; 20],
                ca_sha256_pin: [5; 32],
                next_serial: 10,
            },
        },
    );
    let token_id = [8u8; 16];
    apply_cmd(
        &store,
        ControllerCommand::IssueJoinToken {
            record: JoinTokenRecord {
                token_id,
                secret_hash: [9; 32],
                role: PeerRole::Agent,
                node_hint: Some("node-1".into()),
                created_by: "admin".into(),
                created_at_ms: 100,
                expires_at_ms: 10_000,
                max_uses: 2,
                used_count: 0,
                revoked: false,
            },
            audit: sample_audit(100, "issue"),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::EnrollCert {
            token_id,
            now_ms: 200,
            cert_record: IssuedCertRecord {
                serial: 10,
                fingerprint: [6; 16],
                role: PeerRole::Agent,
                node_id: "node-1".into(),
                dns_names: vec![],
                ip_addrs: vec![],
                issued_at_ms: 200,
                expires_at_ms: 20_000,
                revoked: false,
            },
            audit: sample_audit(200, "enroll"),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::RenewCert {
            cert_record: IssuedCertRecord {
                serial: 11,
                fingerprint: [7; 16],
                role: PeerRole::Agent,
                node_id: "node-1".into(),
                dns_names: vec![],
                ip_addrs: vec![],
                issued_at_ms: 300,
                expires_at_ms: 30_000,
                revoked: false,
            },
            audit: sample_audit(300, "renew"),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::UpsertAgent {
            record: Box::new(sample_agent(1, ReplicaRole::Primary, Some(group_id))),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::AdminAuditAndState {
            audit: sample_audit(400, "drain"),
            agent_state_update: Some((primary_id, NodeState::Draining)),
            group_update: Some(ReplicaGroupRecord {
                group_id,
                leader_replica: primary_id,
                term: AuthorityTerm(2),
                members: vec![primary_id],
                erasure: None,
                last_promotion_ms: 400,
                sub_quorum_fail_closed: false,
            }),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::CommitFailoverUpdate {
            group_update: None,
            agent_updates: vec![AgentRoleUpdate {
                replica_id: primary_id,
                role: ReplicaRole::Primary,
                node_state: Some(NodeState::Active),
                term: Some(AuthorityTerm(2)),
                durable_order: Some(7),
                heartbeat_ms: Some(500),
            }],
            audit: Some(sample_audit(500, "failover")),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::RegisterOwner {
            owner: sample_owner(),
            audit: sample_audit(600, "owner"),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::CreatePlacement {
            placement: sample_placement(),
            audit: sample_audit(700, "place"),
        },
    );

    // Verify staged-then-rolled-back uncommitted batch leaves cursor at committed state.
    let staged = store
        .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
        .expect("stage noop");
    assert_eq!(
        store.last_log_cursor(),
        (staged.last_order(), AuthorityTerm(1))
    );
    store
        .rollback_uncommitted_from(staged.last_order())
        .expect("rollback");

    let live_snap = store.snapshot.load_full();
    let rebuilt_snap = {
        let guard = store.lock_inner().expect("lock");
        build_snapshot_from_db(&store.db, &guard.meta, &guard.log).expect("rebuild")
    };
    assert_eq!(*live_snap, rebuilt_snap);
    assert_eq!(store.token_and_cert_counts(250).expect("counts"), (1, 2));
}

#[test]
fn store_table_catalog_and_partition_directory_parity_and_epoch_fencing() {
    use contracts::table::{
        AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, ProvisionedThroughput, TableId, TableSchema,
    };

    let dir = tempdir().expect("tempdir");
    let gid = ReplicaGroupId([9; 16]);
    let primary_id = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), gid, primary_id).expect("open store");

    let g1 = ReplicaGroupId([0x21; 16]);
    let g2 = ReplicaGroupId([0x22; 16]);
    let r2 = ReplicaId([2; 16]);
    let group1 = ReplicaGroupRecord {
        group_id: g1,
        leader_replica: primary_id,
        term: AuthorityTerm(1),
        members: vec![primary_id],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    let group2 = ReplicaGroupRecord {
        group_id: g2,
        leader_replica: r2,
        term: AuthorityTerm(1),
        members: vec![r2],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };

    let tid = store.allocate_table_id();
    let pid1 = store.allocate_partition_id();
    assert_eq!(tid, TableId(1));
    assert_eq!(pid1, PartitionId(1));

    let schema = TableSchema {
        id: tid,
        name: "users".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_000,
    };
    let dir1 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: pid1,
            table_id: tid,
            start_key: Vec::new(),
            end_key: None,
            group_id: g1,
            epoch: 1,
        }],
    };

    apply_cmd(
        &store,
        ControllerCommand::CreateTable {
            schema: Box::new(schema.clone()),
            directory: dir1.clone(),
            replica_groups: vec![group1],
            audit: Some(sample_audit(100, "table_create")),
        },
    );

    assert_eq!(
        store.get_table_by_name("users").expect("get by name"),
        Some(schema.clone())
    );
    assert_eq!(
        store.get_table_by_id(tid).expect("get by id"),
        Some(schema.clone())
    );
    assert_eq!(
        store.get_partition_directory(tid).expect("get dir"),
        Some(dir1.clone())
    );
    assert_eq!(store.table_catalog().tables.len(), 1);
    assert_eq!(store.partition_directory().partitions.len(), 1);

    // Duplicate table creation must be rejected cleanly with Conflict.
    let dup_batch = store
        .stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::CreateTable {
                schema: Box::new(schema),
                directory: dir1,
                replica_groups: Vec::new(),
                audit: None,
            },
        )
        .expect("stage dup");
    let dup_outcomes = store
        .apply_committed_up_to(dup_batch.last_order())
        .expect("apply dup");
    assert!(matches!(
        dup_outcomes.last().unwrap().1.clone().into_result(),
        Err(Error::Conflict(_))
    ));

    // Flip partition directory from epoch 1 -> 2 (split at b"m").
    let pid2 = store.allocate_partition_id();
    assert_eq!(pid2, PartitionId(2));
    let dir2 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: pid1,
                table_id: tid,
                start_key: Vec::new(),
                end_key: Some(b"m".to_vec()),
                group_id: g1,
                epoch: 2,
            },
            PartitionRange {
                id: pid2,
                table_id: tid,
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: g2,
                epoch: 2,
            },
        ],
    };
    apply_cmd(
        &store,
        ControllerCommand::FlipPartitionDirectory {
            table_id: tid,
            expected_epoch: 1,
            directory: dir2.clone(),
            replica_groups: vec![group2],
            audit: Some(sample_audit(200, "partition_split")),
        },
    );
    assert_eq!(
        store.get_partition_directory(tid).expect("dir2"),
        Some(dir2.clone())
    );

    // Stale expected_epoch=1 flip must fail with Conflict without mutating epoch 2.
    let stale_batch = store
        .stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::FlipPartitionDirectory {
                table_id: tid,
                expected_epoch: 1,
                directory: dir2.clone(),
                replica_groups: Vec::new(),
                audit: None,
            },
        )
        .expect("stage stale");
    let stale_outcomes = store
        .apply_committed_up_to(stale_batch.last_order())
        .expect("apply stale");
    assert!(matches!(
        stale_outcomes.last().unwrap().1.clone().into_result(),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        store.get_partition_directory(tid).expect("dir2"),
        Some(dir2)
    );

    // Verify snapshot parity vs DB rebuild before delete, then delete and verify again.
    let live_snap = store.snapshot.load_full();
    let rebuilt_snap = {
        let guard = store.lock_inner().expect("lock");
        build_snapshot_from_db(&store.db, &guard.meta, &guard.log).expect("rebuild")
    };
    assert_eq!(*live_snap, rebuilt_snap);

    apply_cmd(
        &store,
        ControllerCommand::DeleteTable {
            table_name: "users".into(),
            audit: Some(sample_audit(300, "table_delete")),
        },
    );
    assert!(store.get_table_by_name("users").expect("gone").is_none());
    assert!(store.get_table_by_id(tid).expect("gone").is_none());
    assert!(
        store
            .get_partition_directory(tid)
            .expect("dir gone")
            .is_none()
    );
    assert_eq!(store.allocate_table_id(), TableId(2));
    assert_eq!(store.allocate_partition_id(), PartitionId(3));

    let live_after = store.snapshot.load_full();
    let rebuilt_after = {
        let guard = store.lock_inner().expect("lock");
        build_snapshot_from_db(&store.db, &guard.meta, &guard.log).expect("rebuild")
    };
    assert_eq!(*live_after, rebuilt_after);
}

#[test]
fn batch_command_delta_ring_overflow_configurable_capacity_and_online_gc() {
    let dir = tempdir().expect("tempdir");
    let custom_cap = 16 * 1024 * 1024_u64;
    let store = ControllerStore::open_with_capacity(
        dir.path(),
        ReplicaGroupId([1; 16]),
        ReplicaId([1; 16]),
        custom_cap,
    )
    .expect("open");
    assert_eq!(store.state_capacity_bytes(), custom_cap);
    store.set_max_delta_ring(3).expect("set ring");

    // Apply a Batch command containing 4 agent registrations -> 1 catchup WAL sync + 1 KV tx.
    let syncs_before = store.wal_sync_count();
    let batch_cmd = ControllerCommand::Batch {
        commands: (1..=4_u8)
            .map(|i| ControllerCommand::UpsertAgent {
                record: Box::new(sample_agent(i, ReplicaRole::Primary, None)),
            })
            .collect(),
    };
    let batch = store
        .stage_leader_batch(AuthorityTerm(1), &batch_cmd)
        .expect("stage");
    let outcomes = store
        .apply_committed_up_to(batch.last_order())
        .expect("apply");
    assert_eq!(outcomes.len(), 1);
    match &outcomes[0].1 {
        super::ApplyOutcome::Batch(items) => assert_eq!(items.len(), 4),
        other => panic!("expected Batch outcome, got {other:?}"),
    }
    assert_eq!(store.wal_sync_count(), syncs_before + 1);

    // Apply 3 more individual revisions so the bounded ring (max=3) drops oldest deltas.
    for i in 5..=7_u8 {
        apply_cmd(
            &store,
            ControllerCommand::UpsertAgent {
                record: Box::new(sample_agent(i, ReplicaRole::Follower, None)),
            },
        );
    }

    let all_agents = store.list_agents().expect("agents");

    // Requesting a recent revision in the ring returns incremental deltas.
    let (_, _, delta_inc, full_inc) = store.watch_topology_delta(5, Some(100), &all_agents);
    let delta_inc = delta_inc.expect("incremental delta");
    assert!(!delta_inc.requires_full_resync);
    assert!(full_inc.is_none());

    // Requesting an old revision evicted from the 3-entry ring forces full ClusterMapEpoch resync.
    let (_, _, delta_full, full) = store.watch_topology_delta(1, Some(100), &all_agents);
    assert!(delta_full.expect("overflow delta").requires_full_resync);
    assert_eq!(full.expect("full map").agents.len(), 7);

    // Online GC deletes expired join tokens cleanly.
    let expired_token = JoinTokenRecord {
        token_id: [9; 16],
        secret_hash: [8; 32],
        role: PeerRole::Agent,
        node_hint: Some("node-expired".into()),
        created_by: "admin".into(),
        created_at_ms: 500,
        expires_at_ms: 1_000,
        max_uses: 1,
        used_count: 0,
        revoked: false,
    };
    apply_cmd(
        &store,
        ControllerCommand::IssueJoinToken {
            record: expired_token,
            audit: sample_audit(500, "issue_token"),
        },
    );
    assert!(store.get_join_token(&[9; 16]).expect("token").is_some());

    apply_cmd(&store, ControllerCommand::GcExpiredState { now_ms: 2_000 });
    assert!(store.get_join_token(&[9; 16]).expect("token").is_none());
}

#[test]
fn external_auth_persist_mask_secret_preserve_scim_rotate_and_reopen_parity() {
    let dir = tempdir().expect("tempdir");
    let store = ControllerStore::open(dir.path(), ReplicaGroupId([2; 16]), ReplicaId([2; 16]))
        .expect("open");

    let initial = store.external_auth_config();
    assert!(!initial.oidc.enabled);
    assert!(!initial.saml.enabled);
    assert!(!initial.scim.enabled);
    assert!(initial.workload_oidc_issuers.is_empty());
    assert_eq!(initial.updated_at_ms, 0);

    let workload_issuer = contracts::ops::WorkloadOidcIssuerConfig {
        name: "k8s-sa".into(),
        issuer_url: "https://kubernetes.default.svc.cluster.local".into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
        jwks_uri_override: Some("   ".into()),
        enabled: true,
    };

    let req1 = contracts::ops::ExternalAuthUpsertReq {
        oidc: contracts::ops::OidcExternalAuthUpsertReq {
            enabled: true,
            preset: contracts::ops::OidcPreset::Okta,
            issuer_url: "https://idp.example.com".into(),
            client_id: "console-app".into(),
            client_secret: Some("super-secret-oidc-key-9999".into()),
            admin_claim: "groups".into(),
            admin_value: "cluster-admins".into(),
        },
        saml: contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: None,
            idp_metadata_xml: Some("<EntityDescriptor entityID=\"urn:idp\"/>".into()),
            sp_entity_id: Some("urn:gamja:sp".into()),
        },
        scim: contracts::ops::ScimExternalAuthUpsertReq { enabled: true },
        workload_oidc_issuers: vec![workload_issuer.clone()],
    };
    let stored1 = super::commands::StoredExternalAuthConfig::from_upsert(
        &req1,
        &store.external_auth_internal(),
        1_700_000_001_000,
    );
    apply_cmd(
        &store,
        ControllerCommand::UpsertExternalAuth {
            config: stored1,
            audit: sample_audit(1_700_000_001_000, "external_auth_upsert"),
        },
    );

    let view1 = store.external_auth_config();
    assert!(view1.oidc.enabled);
    assert_eq!(view1.oidc.preset, contracts::ops::OidcPreset::Okta);
    assert_eq!(view1.oidc.client_secret_masked.as_deref(), Some("****9999"));
    assert_eq!(view1.saml.sp_entity_id.as_deref(), Some("urn:gamja:sp"));
    assert!(view1.scim.enabled);
    assert_eq!(
        view1.workload_oidc_issuers,
        vec![workload_issuer.normalized()]
    );
    assert_eq!(view1.workload_oidc_issuers[0].jwks_uri_override, None);
    let raw_dbg = format!("{:?}", store.external_auth_internal());
    assert!(!raw_dbg.contains("super-secret-oidc-key-9999"));

    let token_hash = "ab".repeat(32);
    apply_cmd(
        &store,
        ControllerCommand::RotateScimToken {
            token_hash: token_hash.clone(),
            token_masked: "scim***cafe".into(),
            updated_at_ms: 1_700_000_002_000,
            audit: sample_audit(1_700_000_002_000, "scim_token_rotate"),
        },
    );
    let view2 = store.external_auth_config();
    assert_eq!(view2.scim.token_masked.as_deref(), Some("scim***cafe"));
    assert_eq!(
        store.external_auth_internal().scim.token_hash.as_deref(),
        Some(token_hash.as_str())
    );

    // Upsert with client_secret: None must preserve existing OIDC secret & rotated SCIM token hash.
    let req2 = contracts::ops::ExternalAuthUpsertReq {
        oidc: contracts::ops::OidcExternalAuthUpsertReq {
            enabled: true,
            preset: contracts::ops::OidcPreset::Okta,
            issuer_url: "https://idp.example.com".into(),
            client_id: "console-app".into(),
            client_secret: None,
            admin_claim: "groups".into(),
            admin_value: "platform-admins".into(),
        },
        saml: req1.saml.clone(),
        scim: req1.scim,
        workload_oidc_issuers: req1.workload_oidc_issuers.clone(),
    };
    let stored2 = super::commands::StoredExternalAuthConfig::from_upsert(
        &req2,
        &store.external_auth_internal(),
        1_700_000_003_000,
    );
    apply_cmd(
        &store,
        ControllerCommand::UpsertExternalAuth {
            config: stored2,
            audit: sample_audit(1_700_000_003_000, "external_auth_upsert"),
        },
    );
    let view3 = store.external_auth_config();
    assert_eq!(view3.oidc.client_secret_masked.as_deref(), Some("****9999"));
    assert_eq!(view3.oidc.admin_value, "platform-admins");
    assert_eq!(view3.scim.token_masked.as_deref(), Some("scim***cafe"));
    drop(store);

    let reopened = ControllerStore::open(dir.path(), ReplicaGroupId([2; 16]), ReplicaId([2; 16]))
        .expect("reopen");
    assert_eq!(reopened.external_auth_config(), view3);
    assert_eq!(
        reopened.external_auth_internal().scim.token_hash.as_deref(),
        Some(token_hash.as_str())
    );
}

#[test]
fn snapshot_substructs_derive_eq_and_ephemeral_delta_ring_isolation() {
    use super::snapshot::ControllerReadSnapshot;
    use contracts::controller::TopologyDelta;

    let base = ControllerReadSnapshot::default();
    let mut with_ring = base.clone();
    with_ring.topology.delta_ring.max_entries = 1;
    Arc::make_mut(&mut with_ring.topology.delta_ring.entries).push_back(Arc::new(TopologyDelta {
        from_revision: 0,
        to_revision: 1,
        epoch: 1,
        ..TopologyDelta::default()
    }));
    // Ephemeral delta_ring differences must not break persistent snapshot equality.
    assert_eq!(base, with_ring);
    assert_eq!(base.topology, with_ring.topology);

    let mut diff_topo = base.clone();
    diff_topo.topology.issued_certs_count = 42;
    assert_ne!(base.topology, diff_topo.topology);
    assert_ne!(base, diff_topo);

    let mut diff_cat = base.clone();
    Arc::make_mut(&mut diff_cat.catalog.table_catalog)
        .table_ids
        .insert(contracts::table::TableId(1), "t1".into());
    assert_ne!(base.catalog, diff_cat.catalog);
    assert_ne!(base, diff_cat);

    let mut diff_ops = base.clone();
    Arc::make_mut(&mut diff_ops.ops.branch_timestamps).insert(1_000, 7);
    assert_ne!(base.ops, diff_ops.ops);
    assert_ne!(base, diff_ops);

    let mut diff_sec = base.clone();
    diff_sec.security.shield_suspected_alerts_total = 3;
    assert_ne!(base.security, diff_sec.security);
    assert_ne!(base, diff_sec);
}

#[test]
fn snapshot_delta_merge_equivalence_across_all_domains() {
    use super::commands::RaftMeta;
    use super::snapshot::{
        CatalogSnapshotDelta, ControllerReadSnapshot, OpsSnapshotDelta, SecuritySnapshotDelta,
        SnapshotDelta, TopologySnapshotDelta,
    };
    use contracts::{
        security_shield::ShieldPolicy,
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
            PartitionRange, ProvisionedThroughput, TableId, TableSchema,
        },
    };
    use transport::control::RebalanceThrottleRecord;

    let dir = tempdir().expect("tempdir");
    let log = CatchupLog::open(dir.path().join("catchup.log")).expect("log");

    let tid = TableId(5);
    let gid = ReplicaGroupId([5; 16]);
    let schema = TableSchema {
        id: tid,
        name: "events".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 100,
    };
    let part_dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: Vec::new(),
            end_key: None,
            group_id: gid,
            epoch: 1,
        }],
    };

    let d1 = SnapshotDelta {
        topology: TopologySnapshotDelta {
            agents: vec![sample_agent(1, ReplicaRole::Primary, Some(gid))],
            issued_certs_count: Some(1),
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![schema],
            upsert_directories: vec![part_dir],
            ..CatalogSnapshotDelta::default()
        },
        ops: OpsSnapshotDelta {
            upsert_branch_timestamps: vec![(1_000, 1)],
            ..OpsSnapshotDelta::default()
        },
        security: SecuritySnapshotDelta {
            shield_suspected_alerts_delta: 2,
            ..SecuritySnapshotDelta::default()
        },
    };
    let d2 = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups: vec![ReplicaGroupRecord {
                group_id: gid,
                leader_replica: ReplicaId([1; 16]),
                term: AuthorityTerm(1),
                members: vec![ReplicaId([1; 16])],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }],
            issued_certs_count: Some(2),
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta::default(),
        ops: OpsSnapshotDelta {
            upsert_rebalance_throttles: vec![RebalanceThrottleRecord {
                target: "rack-1".into(),
                mbps: 120,
                updated_at_ms: 2_000,
            }],
            ..OpsSnapshotDelta::default()
        },
        security: SecuritySnapshotDelta {
            shield_policy: Some(ShieldPolicy {
                enabled: true,
                ..ShieldPolicy::default()
            }),
            shield_suspected_alerts_delta: 5,
            ..SecuritySnapshotDelta::default()
        },
    };

    let meta1 = RaftMeta {
        revision: 1,
        applied_order: 1,
        applied_term: 1,
        ..RaftMeta::default()
    };
    let meta2 = RaftMeta {
        revision: 2,
        applied_order: 2,
        applied_term: 1,
        ..RaftMeta::default()
    };

    let base = ControllerReadSnapshot::default();
    let seq = base
        .apply_delta(&meta1, &log, d1.clone())
        .apply_delta(&meta2, &log, d2.clone());

    let mut merged = d1;
    merged.merge(d2);
    let combined = base.apply_delta(&meta2, &log, merged);

    assert_eq!(seq, combined);
    assert_eq!(combined.topology.issued_certs_count, 2);
    assert_eq!(combined.security.shield_suspected_alerts_total, 7);
    assert!(combined.security.shield_policy.enabled);
    assert_eq!(combined.catalog.table_catalog.tables.len(), 1);
    assert_eq!(combined.ops.rebalance_throttles.len(), 1);
}

#[test]
fn arc_read_helpers_share_arc_instances_without_deep_cloning() {
    let dir = tempdir().expect("tempdir");
    let store = ControllerStore::open(dir.path(), ReplicaGroupId([3; 16]), ReplicaId([3; 16]))
        .expect("open");

    apply_cmd(
        &store,
        ControllerCommand::InitCa {
            root: CaRootRecord {
                cluster_id: "arc-cluster".into(),
                root_cert_pem: "pem".into(),
                root_key_pkcs8_der: vec![1, 2, 3],
                ski: [4; 20],
                ca_sha256_pin: [5; 32],
                next_serial: 1,
            },
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::SetScrubIops {
            config: transport::control::ScrubIopsLimitRecord {
                target_node_id: "node-1".into(),
                iops_limit: 500,
                updated_at_ms: 100,
            },
            audit: sample_audit(100, "scrub_iops"),
        },
    );
    apply_cmd(
        &store,
        ControllerCommand::UpsertShieldPolicy {
            policy: Box::new(contracts::security_shield::ShieldPolicy {
                enabled: true,
                ..contracts::security_shield::ShieldPolicy::default()
            }),
            audit: sample_audit(101, "shield_policy"),
        },
    );

    let ca_before = store.get_ca_root().expect("ca").expect("some ca");
    let scrub_before = store.get_scrub_iops_limit("node-1").expect("some scrub");
    let shield_before = store.shield_policy();
    let gate_before = store.feature_gate();
    let catalog_before = store.table_catalog();

    // Repeated reads return the exact same Arc pointer without cloning inner records.
    assert!(Arc::ptr_eq(
        &ca_before,
        &store.get_ca_root().expect("ca").expect("some ca")
    ));
    assert!(Arc::ptr_eq(
        &scrub_before,
        &store.get_scrub_iops_limit("node-1").expect("some scrub")
    ));
    assert!(Arc::ptr_eq(&shield_before, &store.shield_policy()));

    // Mutate an unrelated ops field; topology/catalog/security Arcs remain structurally shared.
    apply_cmd(
        &store,
        ControllerCommand::SetRebalanceThrottle {
            config: transport::control::RebalanceThrottleRecord {
                target: "rack-a".into(),
                mbps: 100,
                updated_at_ms: 200,
            },
            audit: sample_audit(200, "rebalance_throttle"),
        },
    );

    assert!(Arc::ptr_eq(
        &ca_before,
        &store.get_ca_root().expect("ca").expect("some ca")
    ));
    assert!(Arc::ptr_eq(
        &scrub_before,
        &store.get_scrub_iops_limit("node-1").expect("some scrub")
    ));
    assert!(Arc::ptr_eq(&shield_before, &store.shield_policy()));
    assert!(Arc::ptr_eq(&gate_before, &store.feature_gate()));
    assert!(Arc::ptr_eq(&catalog_before, &store.table_catalog()));
}
