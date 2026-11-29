use super::{
    ConsensusEngine,
    peers::{PeerReplicateResult, replicate_to_single_peer},
    types::{ConsensusRole, PeerProgress, PendingProposal, ProposeError},
};
use crate::{
    ca::CaRootRecord,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{
    controller::LeaderRedirect,
    replication::{AuthorityTerm, ReplicaId, ReplicatedBatch},
};
use model::{Error, Result};
use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const MAX_GROUP_COMMIT_COMMANDS: usize = 32;
const GROUP_COMMIT_COALESCE_WINDOW: Duration = Duration::from_micros(250);

struct FlusherGuard<'a> {
    engine: &'a ConsensusEngine,
    armed: bool,
}

impl Drop for FlusherGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut q = self
                .engine
                .propose_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            q.flushing = false;
        }
    }
}

impl ConsensusEngine {
    /// Ensure this node is currently Leader (and CA is bootstrapped); else return `ProposeError::NotLeader`.
    pub fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError> {
        let (term, needs_ca) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.role != ConsensusRole::Leader {
                return Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: st.leader_id,
                    leader_addr: st.leader_addr.as_deref().map(str::to_owned),
                    term: AuthorityTerm(st.current_term),
                    message: if st.leader_addr.is_some() {
                        "redirecting to active controller leader".into()
                    } else {
                        "controller quorum unavailable: no active leader".into()
                    },
                }));
            }
            (st.current_term, !st.ca_initialized)
        };
        if !self.peers.is_empty() {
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

    /// Ensure this controller (Leader or healthy Follower) has an active quorum lease
    /// so read-only discovery, topology, partition directories, and `/v1/ctrl/watch-delta`
    /// can be served directly from wait-free `ArcSwap<ControllerReadSnapshot>`.
    pub fn require_readable_quorum(
        &self,
    ) -> std::result::Result<(AuthorityTerm, ReplicaId, String), ProposeError> {
        if self.peers.is_empty() {
            let term = AuthorityTerm(
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .current_term,
            );
            return Ok((
                term,
                self.config.replica_id,
                self.advertise_addr.as_ref().to_owned(),
            ));
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.role {
            ConsensusRole::Leader => {
                if st.last_quorum_ack.elapsed()
                    > Duration::from_millis(self.config.election_timeout_min_ms)
                {
                    drop(st);
                    self.step_down_quorum_lost();
                    return Err(ProposeError::NoQuorum(
                        "controller leader lost quorum lease".into(),
                    ));
                }
                Ok((
                    AuthorityTerm(st.current_term),
                    self.config.replica_id,
                    self.advertise_addr.as_ref().to_owned(),
                ))
            }
            ConsensusRole::Follower => {
                let lease_window = Duration::from_millis(self.config.election_timeout_max_ms);
                if let (Some(lid), Some(laddr)) = (st.leader_id, st.leader_addr.as_deref())
                    && st.last_leader_contact.elapsed() <= lease_window
                {
                    Ok((AuthorityTerm(st.current_term), lid, laddr.to_owned()))
                } else {
                    Err(ProposeError::NoQuorum(
                        "controller follower lacks active leader quorum lease".into(),
                    ))
                }
            }
            ConsensusRole::Candidate => Err(ProposeError::NoQuorum(
                "controller leader election in progress".into(),
            )),
        }
    }

    /// Propose a deterministic `ControllerCommand` through the Leader Group-Commit waiter queue,
    /// coalescing concurrent callers into a single batched Raft replication + single `fsync`.
    pub fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        if !self.is_leader() {
            return Err(ProposeError::NotLeader(
                self.leader_redirect("not leader; follow leader_addr"),
            ));
        }
        // Sync waiter channel for Raft group-commit coalescing on controller OS threads.
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = mpsc::sync_channel(1);
        let become_flusher = {
            let mut q = self.propose_queue.lock().unwrap_or_else(|e| e.into_inner());
            q.pending.push_back(PendingProposal { command, tx });
            if !q.flushing {
                q.flushing = true;
                true
            } else {
                false
            }
        };
        if become_flusher {
            self.run_group_commit_flusher();
        }
        rx.recv().unwrap_or_else(|_| {
            Err(ProposeError::NoQuorum(
                "controller group-commit waiter channel dropped".into(),
            ))
        })
    }

    fn run_group_commit_flusher(&self) {
        let mut guard = FlusherGuard {
            engine: self,
            armed: true,
        };
        loop {
            let should_linger = {
                let q = self.propose_queue.lock().unwrap_or_else(|e| e.into_inner());
                q.pending.len() == 1 && !self.shutdown_signal.is_stopped()
            };
            if should_linger {
                // Short sync coalesce linger window inside Raft group-commit flusher.
                #[allow(clippy::disallowed_methods)]
                thread::sleep(GROUP_COMMIT_COALESCE_WINDOW);
            }

            let batch_items: Vec<PendingProposal> = {
                let mut q = self.propose_queue.lock().unwrap_or_else(|e| e.into_inner());
                if q.pending.is_empty() {
                    q.flushing = false;
                    guard.armed = false;
                    return;
                }
                let take = q.pending.len().min(MAX_GROUP_COMMIT_COMMANDS);
                q.pending.drain(..take).collect()
            };

            let mut cmds = Vec::with_capacity(batch_items.len());
            let mut waiters = Vec::with_capacity(batch_items.len());
            for item in batch_items {
                cmds.push(item.command);
                waiters.push(item.tx);
            }
            let single = cmds.len() == 1;
            let mut cmd_iter = cmds.into_iter();
            let Some(first_cmd) = cmd_iter.next() else {
                continue;
            };
            let proposal = if single {
                first_cmd
            } else {
                let mut all = Vec::with_capacity(1 + cmd_iter.len());
                all.push(first_cmd);
                all.extend(cmd_iter);
                ControllerCommand::Batch { commands: all }
            };

            let result = {
                let _lock = self.propose_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.propose_locked(proposal)
            };

            match result {
                Ok(ApplyOutcome::Batch(outcomes)) if !single => {
                    let mut out_iter = outcomes.into_iter();
                    for tx in waiters {
                        let res = out_iter.next().unwrap_or(ApplyOutcome::Ok {
                            revision: self.store.raft_meta().revision,
                            audit: None,
                        });
                        let _ = tx.send(Ok(res));
                    }
                }
                Ok(outcome) => {
                    let mut iter = waiters.into_iter().peekable();
                    while let Some(tx) = iter.next() {
                        if iter.peek().is_none() {
                            let _ = tx.send(Ok(outcome));
                            break;
                        }
                        let _ = tx.send(Ok(outcome.clone()));
                    }
                }
                Err(err) => {
                    let mut iter = waiters.into_iter().peekable();
                    while let Some(tx) = iter.next() {
                        if iter.peek().is_none() {
                            let _ = tx.send(Err(err));
                            break;
                        }
                        let _ = tx.send(Err(clone_propose_error(&err)));
                    }
                }
            }
        }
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
                    leader_addr: st.leader_addr.as_deref().map(str::to_owned),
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

        let batch = Arc::new(self.store.stage_leader_batch(term, &command)?);
        let target_order = batch.last_order();

        if !self.peers.is_empty() {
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
        if self.store.get_ca_root()?.is_some() {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ca_initialized = true;
        }

        // Push commit index to followers promptly (best-effort async fire-and-forget).
        if !self.peers.is_empty() {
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
        batch: &Arc<ReplicatedBatch>,
    ) -> std::result::Result<(), ProposeError> {
        let quorum = self.config.quorum();
        let (tx, rx) = std::sync::mpsc::channel();
        let total_peers = self.peers.len();

        for peer in self.peers.iter() {
            let peer = Arc::clone(peer);
            let tx = tx.clone();
            let store = Arc::clone(&self.store);
            let tls = Arc::clone(&self.tls);
            let batch = Arc::clone(batch);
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
                    self.step_down_to_term(current_term.0, None, None)?;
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

fn clone_propose_error(err: &ProposeError) -> ProposeError {
    match err {
        ProposeError::NotLeader(r) => ProposeError::NotLeader(r.clone()),
        ProposeError::NoQuorum(m) => ProposeError::NoQuorum(m.clone()),
        ProposeError::Other(e) => ProposeError::Other(match e {
            Error::NotFound => Error::NotFound,
            Error::Unauthorized => Error::Unauthorized,
            Error::Conflict(m) => Error::Conflict(m.clone()),
            Error::ResourceExhausted(m) => Error::ResourceExhausted(m.clone()),
            Error::OutcomeUnknown(m) => Error::OutcomeUnknown(m.clone()),
            Error::Corruption(m) => Error::Corruption(m.clone()),
            Error::InvalidArgument(m) => Error::InvalidArgument(m),
            other => Error::Backend(Box::new(std::io::Error::other(other.to_string()))),
        }),
    }
}
