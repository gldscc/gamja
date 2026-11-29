use crate::{
    config::ControllerConfig,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{controller::LeaderRedirect, replication::ReplicaId};
use model::Error;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(super) struct PendingProposal {
    pub(super) command: ControllerCommand,
    // Sync reply channel for blocking ConsensusEngine::propose group-commit waiters.
    #[allow(clippy::disallowed_types)]
    pub(super) tx: mpsc::SyncSender<std::result::Result<ApplyOutcome, ProposeError>>,
}

#[derive(Default)]
pub(super) struct ProposeQueue {
    pub(super) pending: VecDeque<PendingProposal>,
    pub(super) flushing: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusRole {
    Follower,
    Candidate,
    Leader,
}

#[derive(Clone, Debug)]
pub(super) struct PeerProgress {
    pub(super) reachable: bool,
    pub(super) durable_order: u64,
}

pub(super) struct ConsensusState {
    pub(super) role: ConsensusRole,
    pub(super) current_term: u64,
    pub(super) leader_id: Option<ReplicaId>,
    pub(super) leader_addr: Option<Arc<str>>,
    pub(super) election_deadline: Instant,
    pub(super) last_quorum_ack: Instant,
    pub(super) last_leader_contact: Instant,
    pub(super) peer_progress: BTreeMap<ReplicaId, PeerProgress>,
    pub(super) ca_initialized: bool,
}

/// Error returned when a proposal cannot execute locally on this controller node.
#[derive(Debug)]
pub enum ProposeError {
    /// This node is not the leader; caller should follow `LeaderRedirect` (`421`) or fail closed (`503`).
    NotLeader(LeaderRedirect),
    /// Quorum is unavailable (`< q` replicas reachable) -> fail closed (`503`).
    NoQuorum(String),
    /// Domain or storage error.
    Other(Error),
}

impl From<Error> for ProposeError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

#[derive(Clone)]
pub(crate) struct ControllerTlsMaterial {
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

pub(super) fn random_election_timeout(config: &ControllerConfig) -> Duration {
    random_duration_ms(
        config.election_timeout_min_ms,
        config.election_timeout_max_ms,
    )
}

pub(super) fn random_duration_ms(min_ms: u64, max_ms: u64) -> Duration {
    if max_ms <= min_ms {
        return Duration::from_millis(min_ms);
    }
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    let span = max_ms - min_ms;
    let offset = u64::from_le_bytes(bytes) % span;
    Duration::from_millis(min_ms + offset)
}
