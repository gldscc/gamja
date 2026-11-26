use super::{
    COMMAND_MUTATION_TAG, ControllerCommand, ControllerStore, MAX_CATCHUP_LOG_BYTES,
    catchup::CatchupLog,
};
use crate::{audit::AuditInput, ca::JoinTokenRecord};
use bytes::Bytes;
use contracts::{
    agent::{AgentStatus, DiskGcStats, ElasticMemoryStats, NodeState, StoreActivity},
    controller::{AgentRecord, PeerRole},
    replication::{
        AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicatedBatch, ReplicatedEntry,
    },
};
use model::ChunkId;
use std::fs;
use tempfile::tempdir;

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

    let mk_agent = |id: u8, role: ReplicaRole| AgentRecord {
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
            group_id: Some(group_id),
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
        }),
    };

    for id in [2u8, 3u8, 1u8] {
        let role = if id == 1 {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        };
        let batch = store
            .stage_leader_batch(
                AuthorityTerm(1),
                &ControllerCommand::UpsertAgent {
                    record: Box::new(mk_agent(id, role)),
                },
            )
            .expect("stage upsert");
        store
            .apply_committed_up_to(batch.last_order())
            .expect("apply upsert");
    }

    let grp = store
        .find_replica_group(group_id)
        .expect("find group")
        .expect("group exists");
    assert_eq!(grp.members.len(), 3);
    assert_eq!(grp.leader_replica, primary_id);

    let token_id = [4u8; 16];
    let issue = store
        .stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::IssueJoinToken {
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
                audit: AuditInput {
                    timestamp_ms: 1,
                    actor: "test".into(),
                    actor_role: PeerRole::CliAdmin,
                    action: "issue_join_token".into(),
                    target: "t".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "issued".into(),
                },
            },
        )
        .expect("stage issue");
    store
        .apply_committed_up_to(issue.last_order())
        .expect("apply issue");

    let revoke = store
        .stage_leader_batch(
            AuthorityTerm(1),
            &ControllerCommand::RevokeJoinToken {
                token_id,
                audit: AuditInput {
                    timestamp_ms: 2,
                    actor: "test".into(),
                    actor_role: PeerRole::CliAdmin,
                    action: "revoke_join_token".into(),
                    target: "t".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "revoked".into(),
                },
            },
        )
        .expect("stage revoke");
    store
        .apply_committed_up_to(revoke.last_order())
        .expect("apply revoke");
    assert!(
        store
            .get_join_token(&token_id)
            .expect("get token")
            .expect("token exists")
            .revoked
    );
}
