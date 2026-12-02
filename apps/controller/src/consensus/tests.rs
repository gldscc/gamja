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
use model::MutexExt;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

#[test]
fn step_down_vote_and_heartbeat_fail_closed_on_persist_term_failure() {
    let dir = tempdir().unwrap();
    let (gid, rid, peer) = (
        ReplicaGroupId([7; 16]),
        ReplicaId([1; 16]),
        ReplicaId([2; 16]),
    );
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let cfg = ControllerConfig {
        cluster_id: "consensus-fail-closed-test".into(),
        group_id: gid,
        replica_id: rid,
        node_id: "ctrl-1".into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.path().to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
    };
    let eng = ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![])).unwrap();
    let paddr: Arc<str> = Arc::from("https://127.0.0.1:7444");
    assert_eq!(
        (eng.role(), eng.store().raft_meta().current_term),
        (ConsensusRole::Leader, 1)
    );

    let assert_demoted_term1 = || {
        let st = eng.state.lock_or_recover();
        assert_eq!(
            (st.role, st.leader_id, st.current_term),
            (ConsensusRole::Follower, None, 1)
        );
        assert!(st.leader_addr.is_none());
        assert_eq!(eng.store().raft_meta().current_term, 1);
    };

    eng.store().inject_persist_term_failure(true);
    assert!(
        eng.step_down_to_term(5, Some(peer), Some(Arc::clone(&paddr)))
            .is_err()
    );
    assert!(!eng.ephemeral().in_leader_grace_window());
    assert_demoted_term1();

    assert!(
        eng.handle_vote(VoteRequest {
            group: gid,
            term: AuthorityTerm(4),
            candidate: peer,
            last_order: 0,
            last_term: AuthorityTerm::ZERO
        })
        .is_err()
    );
    assert_demoted_term1();

    {
        let mut st = eng.state.lock_or_recover();
        st.role = ConsensusRole::Leader;
        st.leader_id = Some(rid);
    }
    assert!(
        eng.handle_heartbeat(ConsensusHeartbeat {
            group: gid,
            term: AuthorityTerm(6),
            leader: peer,
            leader_commit: 0,
            leader_addr: paddr.to_string()
        })
        .is_err()
    );
    assert_demoted_term1();

    eng.store().inject_persist_term_failure(false);
    eng.step_down_to_term(5, Some(peer), Some(Arc::clone(&paddr)))
        .unwrap();
    let st = eng.state.lock_or_recover();
    assert_eq!(
        (
            st.role,
            st.leader_id,
            st.leader_addr.as_deref(),
            st.current_term
        ),
        (ConsensusRole::Follower, Some(peer), Some(paddr.as_ref()), 5)
    );
    assert_eq!(eng.store().raft_meta().current_term, 5);
}
