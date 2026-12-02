use super::{
    ConsensusEngine,
    peers::catch_up_peer,
    types::{ConsensusRole, PeerProgress, random_duration_ms, random_election_timeout},
};
use crate::store::ControllerCommand;
use contracts::{
    controller::{ConsensusHeartbeat, VoteRequest},
    replication::AuthorityTerm,
};
use gateway_kit::ShutdownSignal;
use model::MutexExt;
use pki::unix_now_ms;
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use transport::ControllerClient;

impl ConsensusEngine {
    // -----------------------------------------------------------------------
    // Background Election & Heartbeat State Machine
    // -----------------------------------------------------------------------

    pub(super) fn background_loop(self: Arc<Self>, signal: &ShutdownSignal) {
        let tick = Duration::from_millis(25);
        let heartbeat_period = Duration::from_millis(self.config.heartbeat_interval_ms);
        let mut last_hb_sent = Instant::now() - heartbeat_period;

        while !signal.is_stopped() {
            let (role, election_due, term) = {
                let st = self.state.lock_or_recover();
                (
                    st.role,
                    Instant::now() >= st.election_deadline,
                    st.current_term,
                )
            };

            match role {
                ConsensusRole::Leader => {
                    if last_hb_sent.elapsed() >= heartbeat_period {
                        last_hb_sent = Instant::now();
                        self.send_leader_heartbeats(AuthorityTerm(term));
                    }
                    // Step down if majority hasn't confirmed within election_timeout_min.
                    let lease_expired = {
                        let st = self.state.lock_or_recover();
                        st.role == ConsensusRole::Leader
                            && st.last_quorum_ack.elapsed()
                                > Duration::from_millis(self.config.election_timeout_min_ms)
                    };
                    if lease_expired {
                        self.step_down_quorum_lost();
                    }
                }
                ConsensusRole::Follower | ConsensusRole::Candidate => {
                    if election_due {
                        self.run_election(signal);
                        last_hb_sent = Instant::now() - heartbeat_period;
                    }
                }
            }

            if !signal.wait_interval(tick) {
                break;
            }
        }
    }

    fn run_election(&self, signal: &ShutdownSignal) {
        let (vote_req, new_term) = {
            let mut st = self.state.lock_or_recover();
            let next_term = st.current_term.saturating_add(1);
            let Ok(meta) = self
                .store
                .persist_term_and_vote(next_term, Some(self.config.replica_id))
            else {
                self.demote_locked(st, None, None);
                return;
            };
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Candidate;
            st.leader_id = None;
            st.leader_addr = None;
            st.election_deadline = Instant::now() + random_election_timeout(&self.config);
            let (last_order, last_term) = self.store.last_log_cursor();
            (
                VoteRequest {
                    group: self.config.group_id,
                    term: AuthorityTerm(next_term),
                    candidate: self.config.replica_id,
                    last_order,
                    last_term,
                },
                next_term,
            )
        };

        let quorum = self.config.quorum();
        let total_peers = self.peers.len();
        // Bounded fan-out reply channel for OS-thread Raft RequestVote RPCs (1 reply per peer).
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = std::sync::mpsc::sync_channel(total_peers.max(1));

        for peer in self.peers.iter() {
            let peer = Arc::clone(peer);
            let tx = tx.clone();
            let tls = Arc::clone(&self.tls);
            let req = vote_req;
            let _ = thread::spawn(move || {
                let reply = ControllerClient::request_vote_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &req,
                    Duration::from_millis(350),
                );
                let _ = tx.try_send((peer.replica_id, reply));
            });
        }
        drop(tx);

        let mut votes = 1usize; // self vote
        let mut received = 0usize;
        let mut any_responded = false;
        let deadline = Instant::now() + Duration::from_millis(450);

        while received < total_peers && !signal.is_stopped() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((_, Ok(reply))) => {
                    received += 1;
                    any_responded = true;
                    if reply.term.0 > new_term {
                        if let Err(err) = self.step_down_to_term(reply.term.0, None, None) {
                            model::log::error(
                                "gamja-controller",
                                "failed to persist higher term on vote reply",
                                &[
                                    model::log::Field::u64("term", reply.term.0),
                                    model::log::Field::display("error", &err),
                                ],
                            );
                        }
                        return;
                    }
                    if reply.granted {
                        votes += 1;
                        if votes >= quorum {
                            self.promote_to_leader(new_term);
                            return;
                        }
                    }
                }
                Ok((_, Err(_))) => {
                    received += 1;
                }
                Err(_) => break,
            }
        }

        // Split vote or unreachable peers: pick quick retry backoff if another peer is alive.
        let mut st = self.state.lock_or_recover();
        if st.role == ConsensusRole::Candidate && st.current_term == new_term {
            let retry = if any_responded {
                random_duration_ms(150, 450)
            } else {
                random_election_timeout(&self.config)
            };
            st.election_deadline = Instant::now() + retry;
        }
    }

    fn promote_to_leader(&self, term: u64) {
        {
            let mut st = self.state.lock_or_recover();
            if st.role != ConsensusRole::Candidate || st.current_term != term {
                return;
            }
            let now = Instant::now();
            st.role = ConsensusRole::Leader;
            st.leader_id = Some(self.config.replica_id);
            st.leader_addr = Some(Arc::clone(&self.advertise_addr));
            st.last_quorum_ack = now;
            st.last_leader_contact = now;
        }
        // Start leader_grace_window (2 * heartbeat_interval) before running any failover checks.
        self.liveness.on_become_leader(unix_now_ms());
        // Immediately announce leadership and commit a Noop barrier + CA seed if needed.
        self.send_leader_heartbeats(AuthorityTerm(term));
        let _ = self.propose(ControllerCommand::Noop);
        let _ = self.ensure_ca_seed_committed();
    }

    fn send_leader_heartbeats(&self, term: AuthorityTerm) {
        let meta = self.store.raft_meta();
        let (my_last_order, _) = self.store.last_log_cursor();
        let hb = Arc::new(ConsensusHeartbeat {
            group: self.config.group_id,
            term,
            leader: self.config.replica_id,
            leader_commit: meta.committed_order,
            leader_addr: self.advertise_addr.as_ref().to_owned(),
        });
        let total_peers = self.peers.len();
        let quorum = self.config.quorum();
        // Bounded fan-out reply channel for OS-thread Raft leader heartbeats (1 reply per peer).
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = std::sync::mpsc::sync_channel(total_peers.max(1));

        for peer in self.peers.iter() {
            let peer = Arc::clone(peer);
            let tx = tx.clone();
            let tls = Arc::clone(&self.tls);
            let hb = Arc::clone(&hb);
            let _ = thread::spawn(move || {
                let res = ControllerClient::consensus_heartbeat_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &hb,
                    Duration::from_millis(300),
                );
                let _ = tx.try_send((peer, res));
            });
        }
        drop(tx);

        let mut acks = 1usize;
        let mut lagging_peers = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(350);

        for _ in 0..total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer, Ok(reply))) => {
                    if reply.term.0 > term.0 {
                        if let Err(err) = self.step_down_to_term(reply.term.0, None, None) {
                            model::log::error(
                                "gamja-controller",
                                "failed to persist higher term on heartbeat reply",
                                &[
                                    model::log::Field::u64("term", reply.term.0),
                                    model::log::Field::display("error", &err),
                                ],
                            );
                        }
                        return;
                    }
                    acks += 1;
                    {
                        let mut st = self.state.lock_or_recover();
                        st.peer_progress.insert(
                            peer.replica_id,
                            PeerProgress {
                                reachable: true,
                                durable_order: reply.durable_order,
                            },
                        );
                    }
                    if reply.durable_order < my_last_order {
                        lagging_peers.push((peer, reply.durable_order));
                    }
                }
                Ok((peer, Err(_))) => {
                    let mut st = self.state.lock_or_recover();
                    if let Some(p) = st.peer_progress.get_mut(&peer.replica_id) {
                        p.reachable = false;
                    }
                }
                Err(_) => break,
            }
        }

        if acks >= quorum {
            let mut st = self.state.lock_or_recover();
            if st.role == ConsensusRole::Leader && st.current_term == term.0 {
                st.last_quorum_ack = Instant::now();
            }
        }

        // Catch up any lagging follower in background without blocking heartbeat ticks.
        let leader_id = self.config.replica_id;
        let leader_commit = meta.committed_order;
        for (peer, durable_order) in lagging_peers {
            let store = Arc::clone(&self.store);
            let tls = Arc::clone(&self.tls);
            let _ = thread::spawn(move || {
                catch_up_peer(
                    &peer,
                    &tls,
                    &store,
                    durable_order,
                    term,
                    leader_id,
                    leader_commit,
                );
            });
        }
    }

    pub(super) fn fire_commit_heartbeat(&self, term: AuthorityTerm, leader_commit: u64) {
        let hb = Arc::new(ConsensusHeartbeat {
            group: self.config.group_id,
            term,
            leader: self.config.replica_id,
            leader_commit,
            leader_addr: self.advertise_addr.as_ref().to_owned(),
        });
        for peer in self.peers.iter() {
            let peer = Arc::clone(peer);
            let tls = Arc::clone(&self.tls);
            let hb = Arc::clone(&hb);
            let _ = thread::spawn(move || {
                let _ = ControllerClient::consensus_heartbeat_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &hb,
                    Duration::from_millis(250),
                );
            });
        }
    }
}
