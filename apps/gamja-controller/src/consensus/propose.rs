use super::{
    ConsensusEngine,
    peers::{PeerReplicateResult, replicate_to_single_peer},
    types::{ConsensusRole, PeerProgress, ProposeError},
};
use crate::{
    ca::CaRootRecord,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{
    controller::LeaderRedirect,
    replication::{AuthorityTerm, ReplicatedBatch},
};
use model::{Error, Result};
use std::{
    thread,
    time::{Duration, Instant},
};

impl ConsensusEngine {
    /// Ensure this node is currently Leader (and CA is bootstrapped); else return `ProposeError::NotLeader`.
    pub fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError> {
        let (role, term, redirect, needs_ca) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let redirect = LeaderRedirect {
                leader_id: st.leader_id,
                leader_addr: st.leader_addr.clone(),
                term: AuthorityTerm(st.current_term),
                message: if st.leader_addr.is_some() {
                    "redirecting to active controller leader".into()
                } else {
                    "controller quorum unavailable: no active leader".into()
                },
            };
            (st.role, st.current_term, redirect, !st.ca_initialized)
        };
        if role != ConsensusRole::Leader {
            return Err(ProposeError::NotLeader(redirect));
        }
        if !self.config.peers.is_empty() {
            let expired = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.last_quorum_ack.elapsed()
                    > Duration::from_millis(self.config.election_timeout_min_ms)
            };
            if expired {
                self.step_down_quorum_lost();
                return Err(ProposeError::NoQuorum(
                    "controller leader lost quorum lease".into(),
                ));
            }
        }
        if needs_ca {
            let _ = self.ensure_ca_seed_committed();
        }
        Ok(AuthorityTerm(term))
    }

    /// Propose a deterministic `ControllerCommand` through quorum replication (`>= q` durable fsyncs)
    /// before committing locally to `kv::Database` and returning its `ApplyOutcome`.
    pub fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        let _guard = self.propose_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.propose_locked(command)
    }

    fn propose_locked(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        let term = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.role != ConsensusRole::Leader {
                return Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: st.leader_id,
                    leader_addr: st.leader_addr.clone(),
                    term: AuthorityTerm(st.current_term),
                    message: if st.leader_addr.is_some() {
                        "not leader; follow leader_addr".into()
                    } else {
                        "controller quorum unavailable".into()
                    },
                }));
            }
            AuthorityTerm(st.current_term)
        };

        let batch = self.store.stage_leader_batch(term, &command)?;
        let target_order = batch.last_order();

        if !self.config.peers.is_empty() {
            match self.replicate_batch_to_quorum(&batch) {
                Ok(()) => {}
                Err(err) => {
                    let _ = self.store.rollback_uncommitted_from(target_order);
                    return Err(err);
                }
            }
        }

        // Quorum (>= q replicas) has durably fsynced `batch` -> commit & apply locally!
        let outcomes = self.store.apply_committed_up_to(target_order)?;
        let meta = self.store.raft_meta();
        let _ = self.revision_tx.send(meta.revision);
        if matches!(command, ControllerCommand::InitCa { .. })
            && self.store.get_ca_root()?.is_some()
        {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ca_initialized = true;
        }

        // Push commit index to followers promptly (best-effort async fire-and-forget).
        if !self.config.peers.is_empty() {
            self.fire_commit_heartbeat(term, meta.committed_order);
        }

        let outcome = outcomes
            .into_iter()
            .find(|(ord, _)| *ord == target_order)
            .map(|(_, o)| o)
            .unwrap_or(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            });
        Ok(outcome)
    }

    pub(super) fn ensure_ca_seed_committed(&self) -> Result<()> {
        if self.store.get_ca_root()?.is_some() {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ca_initialized = true;
            return Ok(());
        }
        let seed_path = self.config.ca_seed_path();
        if !seed_path.is_file() {
            return Ok(());
        }
        let raw = std::fs::read(&seed_path)?;
        let root: CaRootRecord = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid ca-seed.json"))?;
        match self.propose(ControllerCommand::InitCa { root }) {
            Ok(_) => Ok(()),
            Err(ProposeError::Other(e)) => Err(e),
            Err(_) => Ok(()),
        }
    }

    fn replicate_batch_to_quorum(
        &self,
        batch: &ReplicatedBatch,
    ) -> std::result::Result<(), ProposeError> {
        let quorum = self.config.quorum();
        let (tx, rx) = std::sync::mpsc::channel();
        let peers = self.config.peers.clone();
        let total_peers = peers.len();

        for peer in peers {
            let tx = tx.clone();
            let store = self.store.clone();
            let tls = self.tls.clone();
            let batch = batch.clone();
            let _ = thread::spawn(move || {
                let res = replicate_to_single_peer(&peer, &tls, &store, &batch);
                let _ = tx.send((peer.replica_id, res));
            });
        }
        drop(tx);

        let mut acks = 1usize; // self already fsynced locally
        let mut received = 0usize;
        let deadline = Instant::now() + Duration::from_millis(1_200);

        while received < total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer_id, PeerReplicateResult::Accepted { durable_order })) => {
                    received += 1;
                    acks += 1;
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.peer_progress.insert(
                        peer_id,
                        PeerProgress {
                            reachable: true,
                            durable_order,
                        },
                    );
                    if acks >= quorum {
                        st.last_quorum_ack = Instant::now();
                        return Ok(());
                    }
                }
                Ok((peer_id, PeerReplicateResult::StaleTerm { current_term })) => {
                    let _ = peer_id;
                    self.step_down_to_term(current_term.0, None, None);
                    return Err(ProposeError::NotLeader(
                        self.leader_redirect("stepped down on higher controller term"),
                    ));
                }
                Ok((peer_id, PeerReplicateResult::Unavailable)) => {
                    received += 1;
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(p) = st.peer_progress.get_mut(&peer_id) {
                        p.reachable = false;
                    }
                }
                Err(_) => break,
            }
        }

        if acks >= quorum {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last_quorum_ack = Instant::now();
            Ok(())
        } else {
            Err(ProposeError::NoQuorum(format!(
                "controller quorum unavailable ({acks}/{quorum} replicas acknowledged)"
            )))
        }
    }
}
