use super::{ConsensusEngine, ConsensusRole};
use crate::{
    config::{
        ControllerConfig, DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES,
    },
    store::ControllerStore,
};
use contracts::{
    controller::{ConsensusHeartbeat, VoteRequest},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn test_config(state_dir: &Path, replica_id: ReplicaId) -> ControllerConfig {
    ControllerConfig {
        cluster_id: "consensus-fail-closed-test".to_owned(),
        group_id: ReplicaGroupId([7; 16]),
        replica_id,
        node_id: "ctrl-1".to_owned(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".to_owned(),
        metrics_bind: None,
        state_dir: state_dir.to_path_buf(),
        peers: Vec::new(),
        cert_dns_names: Vec::new(),
        cert_ip_addrs: Vec::new(),
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
    }
}

fn new_test_engine(state_dir: &Path) -> Arc<ConsensusEngine> {
    let group_id = ReplicaGroupId([7; 16]);
    let replica_id = ReplicaId([1; 16]);
    let store =
        Arc::new(ControllerStore::open(state_dir, group_id, replica_id).expect("open store"));
    let cfg = test_config(state_dir, replica_id);
    ConsensusEngine::new(
        cfg,
        store,
        Vec::new(),
        Vec::new(),
        Zeroizing::new(Vec::new()),
    )
    .expect("create consensus engine")
}

#[test]
fn step_down_to_term_fails_closed_when_persist_term_and_vote_fails() {
    let dir = tempdir().expect("tempdir");
    let engine = new_test_engine(dir.path());
    let peer_id = ReplicaId([2; 16]);
    let peer_addr: Arc<str> = Arc::from("https://127.0.0.1:7444");

    assert_eq!(engine.role(), ConsensusRole::Leader);
    assert_eq!(engine.store().raft_meta().current_term, 1);

    engine.store().inject_persist_term_failure(true);
    let res = engine.step_down_to_term(5, Some(peer_id), Some(Arc::clone(&peer_addr)));
    assert!(
        res.is_err(),
        "step_down_to_term must return Err when persist_term_and_vote fails"
    );

    let st = engine.state.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(st.role, ConsensusRole::Follower);
    assert_eq!(st.leader_id, None);
    assert!(st.leader_addr.is_none());
    assert_eq!(
        st.current_term, 1,
        "in-memory current_term must not advance past previously persisted term"
    );
    drop(st);

    assert_eq!(engine.store().raft_meta().current_term, 1);
    assert!(!engine.liveness().in_leader_grace_window());

    // Once persistence recovers, stepping down to the higher term succeeds and updates state.
    engine.store().inject_persist_term_failure(false);
    engine
        .step_down_to_term(5, Some(peer_id), Some(Arc::clone(&peer_addr)))
        .expect("step_down_to_term recovers once persistence succeeds");

    let st = engine.state.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(st.role, ConsensusRole::Follower);
    assert_eq!(st.leader_id, Some(peer_id));
    assert_eq!(st.leader_addr.as_deref(), Some(peer_addr.as_ref()));
    assert_eq!(st.current_term, 5);
    drop(st);
    assert_eq!(engine.store().raft_meta().current_term, 5);
}

#[test]
fn handle_vote_and_heartbeat_fail_closed_on_persist_term_failure() {
    let dir = tempdir().expect("tempdir");
    let engine = new_test_engine(dir.path());
    let peer_id = ReplicaId([2; 16]);

    engine.store().inject_persist_term_failure(true);
    let vote_res = engine.handle_vote(VoteRequest {
        group: ReplicaGroupId([7; 16]),
        term: AuthorityTerm(4),
        candidate: peer_id,
        last_order: 0,
        last_term: AuthorityTerm::ZERO,
    });
    assert!(vote_res.is_err());
    {
        let st = engine.state.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(st.role, ConsensusRole::Follower);
        assert_eq!(st.leader_id, None);
        assert_eq!(st.current_term, 1);
    }

    // Restore leader state and verify handle_heartbeat also demotes fail-closed without advancing term.
    {
        let mut st = engine.state.lock().unwrap_or_else(|e| e.into_inner());
        st.role = ConsensusRole::Leader;
        st.leader_id = Some(engine.config().replica_id);
    }
    let hb_res = engine.handle_heartbeat(ConsensusHeartbeat {
        group: ReplicaGroupId([7; 16]),
        term: AuthorityTerm(6),
        leader: peer_id,
        leader_commit: 0,
        leader_addr: "https://127.0.0.1:7444".to_owned(),
    });
    assert!(hb_res.is_err());
    {
        let st = engine.state.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(st.role, ConsensusRole::Follower);
        assert_eq!(st.leader_id, None);
        assert_eq!(st.current_term, 1);
    }
    assert_eq!(engine.store().raft_meta().current_term, 1);
}
