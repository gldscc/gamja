//! Deterministic regression tests for promotion-audit evidence validation (#564).

use crate::audit::AuditInput;
use crate::store::{
    AdvanceClusterEpochCmd, ApplyOutcome, ControllerCommand, ControllerStore,
    RecordPromotionAuditCmd, RejectedKind,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use std::collections::BTreeMap;
use transport::control::GroupPromotionResult;

fn rid(b: u8) -> ReplicaId {
    ReplicaId([b; 16])
}

fn gid(b: u8) -> ReplicaGroupId {
    ReplicaGroupId([b; 16])
}

fn agent(id: u8, role: ReplicaRole) -> AgentRecord {
    AgentRecord {
        replica_id: rid(id),
        pool_id: "pool-0".into(),
        node_id: format!("agent-{id}"),
        rack: String::new(),
        rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(id)),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

fn apply(store: &ControllerStore, cmd: &ControllerCommand) -> ApplyOutcome {
    let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
    store
        .apply_committed_up_to(batch.last_order())
        .unwrap()
        .into_iter()
        .last()
        .unwrap()
        .1
}

fn audit(actor: &str, role: PeerRole) -> AuditInput {
    AuditInput {
        timestamp_ms: 5_000,
        actor: actor.into(),
        actor_role: role,
        action: "promotion_audit".into(),
        target: "epoch:2".into(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: String::new(),
    }
}

fn promo(leader: u8, term: u64, survivors: &[u8]) -> GroupPromotionResult {
    GroupPromotionResult {
        group_id: gid(1),
        new_leader: rid(leader),
        term: AuthorityTerm(term),
        durable_order: 42,
        surviving_members: survivors.iter().copied().map(rid).collect(),
    }
}

fn report(
    epoch: u64,
    promotions: Vec<GroupPromotionResult>,
    actor: &str,
    role: PeerRole,
) -> ControllerCommand {
    ControllerCommand::RecordPromotionAudit(Box::new(RecordPromotionAuditCmd {
        epoch,
        promotions,
        reported_at_ms: 5_000,
        audit: audit(actor, role),
    }))
}

/// Three-member group (leader `rid(1)`, term 2) at cluster epoch 2, plus non-member `rid(9)`.
fn setup(dir: &std::path::Path) -> ControllerStore {
    let store = ControllerStore::open(dir, gid(200), rid(200)).unwrap();
    for (id, role) in [
        (1, ReplicaRole::Primary),
        (2, ReplicaRole::Follower),
        (3, ReplicaRole::Follower),
        (9, ReplicaRole::Follower),
    ] {
        let outcome = apply(
            &store,
            &ControllerCommand::UpsertAgent {
                record: Box::new(agent(id, role)),
            },
        );
        assert!(matches!(outcome, ApplyOutcome::Ok { .. }), "{outcome:?}");
    }
    let outcome = apply(
        &store,
        &ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: gid(1),
                leader_replica: rid(1),
                term: AuthorityTerm(2),
                members: vec![rid(1), rid(2), rid(3)],
                erasure: None,
                last_promotion_ms: 1_000,
                sub_quorum_fail_closed: false,
            }),
        },
    );
    assert!(matches!(outcome, ApplyOutcome::Ok { .. }), "{outcome:?}");
    while store.raft_meta().cluster_epoch < 2 {
        let outcome = apply(
            &store,
            &ControllerCommand::AdvanceClusterEpoch(Box::new(AdvanceClusterEpochCmd {
                failed_agents: vec![],
                reason: "test".into(),
                now_ms: 2_000,
                audit: audit("ctrl-1", PeerRole::Controller),
            })),
        );
        assert!(matches!(outcome, ApplyOutcome::Ok { .. }), "{outcome:?}");
    }
    assert_eq!(store.raft_meta().cluster_epoch, 2);
    let grp = store.find_replica_group(gid(1)).unwrap().unwrap();
    assert_eq!((grp.leader_replica, grp.term), (rid(1), AuthorityTerm(2)));
    store
}

type Fingerprint = (ReplicaGroupRecord, Vec<AgentRecord>, u64, usize);

fn fingerprint(store: &ControllerStore) -> Fingerprint {
    let grp = (*store.find_replica_group(gid(1)).unwrap().unwrap()).clone();
    let agents = [1, 2, 3, 9]
        .into_iter()
        .map(|id| (*store.find_agent_by_replica_id(rid(id)).unwrap().unwrap()).clone())
        .collect();
    let meta = store.raft_meta();
    let audits = store.list_audit(0, 64).unwrap().0.len();
    (grp, agents, meta.revision, audits)
}

fn assert_rejected(store: &ControllerStore, cmd: &ControllerCommand, kind: RejectedKind) {
    let before = fingerprint(store);
    match apply(store, cmd) {
        ApplyOutcome::Rejected { kind: got, .. } => assert_eq!(got, kind),
        other => panic!("expected {kind:?} rejection, got {other:?}"),
    }
    assert_eq!(
        fingerprint(store),
        before,
        "rejected report must not mutate state"
    );
}

#[test]
fn stale_and_future_epochs_are_rejected_without_state_change() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    for epoch in [1, 3, u64::MAX] {
        let cmd = report(
            epoch,
            vec![promo(2, 2, &[2, 3])],
            "agent-2",
            PeerRole::Agent,
        );
        assert_rejected(&store, &cmd, RejectedKind::Conflict);
    }
}

#[test]
fn agent_that_is_not_the_reported_leader_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    let wrong = report(2, vec![promo(2, 2, &[2, 3])], "agent-3", PeerRole::Agent);
    assert_rejected(&store, &wrong, RejectedKind::Unauthorized);
    let unknown = report(2, vec![promo(2, 2, &[2, 3])], "agent-77", PeerRole::Agent);
    assert_rejected(&store, &unknown, RejectedKind::Unauthorized);
    let console = report(2, vec![promo(2, 2, &[2, 3])], "agent-2", PeerRole::Console);
    assert_rejected(&store, &console, RejectedKind::Unauthorized);
}

#[test]
fn non_member_leader_is_rejected_even_from_its_own_agent() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    let cmd = report(2, vec![promo(9, 2, &[9, 2, 3])], "agent-9", PeerRole::Agent);
    assert_rejected(&store, &cmd, RejectedKind::InvalidArgument);
}

#[test]
fn lower_and_higher_terms_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    for term in [1, 3] {
        let cmd = report(2, vec![promo(2, term, &[2, 3])], "agent-2", PeerRole::Agent);
        assert_rejected(&store, &cmd, RejectedKind::Conflict);
    }
}

#[test]
fn duplicate_or_non_member_survivors_cannot_satisfy_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    for survivors in [&[2, 2][..], &[2, 9], &[2, 9, 9], &[], &[3, 1]] {
        let cmd = report(2, vec![promo(2, 2, survivors)], "agent-2", PeerRole::Agent);
        assert_rejected(&store, &cmd, RejectedKind::Conflict);
    }
}

#[test]
fn one_invalid_entry_rejects_the_whole_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    let mut missing = promo(2, 2, &[2, 3]);
    missing.group_id = gid(7);
    let cmd = report(
        2,
        vec![promo(2, 2, &[2, 3]), missing],
        "agent-2",
        PeerRole::Agent,
    );
    assert_rejected(&store, &cmd, RejectedKind::NotFound);
    let dup = report(
        2,
        vec![promo(2, 2, &[2, 3]), promo(2, 2, &[2, 3])],
        "agent-2",
        PeerRole::Agent,
    );
    assert_rejected(&store, &dup, RejectedKind::InvalidArgument);
}

#[test]
fn current_valid_report_updates_topology_and_roles_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    let audits_before = store.list_audit(0, 64).unwrap().0.len();
    let cmd = report(
        2,
        vec![promo(2, 2, &[3, 2, 2, 9])],
        "agent-2",
        PeerRole::Agent,
    );
    assert!(matches!(apply(&store, &cmd), ApplyOutcome::Ok { .. }));

    let check = |store: &ControllerStore| {
        let grp = store.find_replica_group(gid(1)).unwrap().unwrap();
        assert_eq!(grp.leader_replica, rid(2));
        assert_eq!(grp.term, AuthorityTerm(2));
        assert_eq!(grp.last_promotion_ms, 5_000);
        assert!(!grp.sub_quorum_fail_closed);
        let role = |id| {
            store
                .find_agent_by_replica_id(rid(id))
                .unwrap()
                .unwrap()
                .role
        };
        assert_eq!(role(2), ReplicaRole::Primary);
        assert_eq!(role(1), ReplicaRole::Follower);
        assert_eq!(role(3), ReplicaRole::Follower);
        let (entries, _, _, _) = store.list_audit(0, 64).unwrap();
        assert_eq!(entries.len(), audits_before + 1);
        assert_eq!(entries.last().unwrap().action, "promotion_audit");
    };
    check(&store);
    drop(store);
    check(&ControllerStore::open(dir.path(), gid(200), rid(200)).unwrap());
}

#[test]
fn controller_reporter_is_not_bound_to_an_agent_identity() {
    let dir = tempfile::tempdir().unwrap();
    let store = setup(dir.path());
    let cmd = report(
        2,
        vec![promo(3, 2, &[1, 3])],
        "ctrl-1",
        PeerRole::Controller,
    );
    assert!(matches!(apply(&store, &cmd), ApplyOutcome::Ok { .. }));
    let grp = store.find_replica_group(gid(1)).unwrap().unwrap();
    assert_eq!(grp.leader_replica, rid(3));
}
