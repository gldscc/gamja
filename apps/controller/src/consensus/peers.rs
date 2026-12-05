use super::types::ControllerTlsMaterial;
use crate::{config::ControllerPeerConfig, store::ControllerStore};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    controller::{ConsensusHeartbeat, ConsensusHeartbeatReply, VoteReply, VoteRequest},
    replication::{AuthorityTerm, ReplicaId, ReplicateReply, ReplicatedBatch},
};
use model::Result;
use parking_lot::Mutex;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use transport::ConsensusPeerClient;

/// Outbound consensus RPC transport abstraction for a single peer replica.
pub(super) trait PeerRpcTransport: Send + Sync + 'static {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply>;

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply>;

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply>;
}

struct CachedConsensusClient {
    material: Arc<ControllerTlsMaterial>,
    client: Arc<ConsensusPeerClient>,
}

/// Production mTLS consensus RPC transport backed by a cached keep-alive [`ConsensusPeerClient`].
///
/// Reuses the warm [`ConsensusPeerClient`] across steady-state Raft votes, heartbeats, and log
/// replications with zero per-RPC PEM re-parsing or TLS handshakes, rebuilding only when
/// `Arc::ptr_eq` detects that [`ControllerTlsMaterial`] rotated.
pub(super) struct TlsPeerTransport {
    tls: Arc<ArcSwap<ControllerTlsMaterial>>,
    cached: ArcSwapOption<CachedConsensusClient>,
    rebuild_lock: Mutex<()>,
}

impl TlsPeerTransport {
    pub(super) fn new(tls: Arc<ArcSwap<ControllerTlsMaterial>>) -> Self {
        Self {
            tls,
            cached: ArcSwapOption::empty(),
            rebuild_lock: Mutex::new(()),
        }
    }

    pub(super) fn client(&self) -> Result<Arc<ConsensusPeerClient>> {
        let current = self.tls.load();
        if let Some(entry) = &*self.cached.load()
            && Arc::ptr_eq(&entry.material, &current)
        {
            return Ok(Arc::clone(&entry.client));
        }

        let _guard = self.rebuild_lock.lock();
        let current = self.tls.load();
        if let Some(entry) = &*self.cached.load()
            && Arc::ptr_eq(&entry.material, &current)
        {
            return Ok(Arc::clone(&entry.client));
        }

        let client = Arc::new(ConsensusPeerClient::new(
            &current.ca_pem,
            &current.cert_pem,
            &current.key_pem,
        )?);
        self.cached.store(Some(Arc::new(CachedConsensusClient {
            material: Arc::clone(&current),
            client: Arc::clone(&client),
        })));
        Ok(client)
    }
}

impl PeerRpcTransport for TlsPeerTransport {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        self.client()?.request_vote(&peer.addr, req, timeout)
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        self.client()?.consensus_heartbeat(&peer.addr, hb, timeout)
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.client()?.replicate_batch(&peer.addr, batch, timeout)
    }
}

pub(super) enum PeerReplicateResult {
    Accepted { durable_order: u64 },
    StaleTerm { current_term: AuthorityTerm },
    Unavailable,
}

#[derive(Clone, Copy)]
pub(super) struct CatchUpTask {
    pub(super) from_order: u64,
    pub(super) leader_term: AuthorityTerm,
    pub(super) leader_id: ReplicaId,
    pub(super) leader_commit: u64,
}

const REPL_RPC_TIMEOUT: Duration = Duration::from_millis(600);

pub(super) fn replicate_to_single_peer(
    peer: &ControllerPeerConfig,
    transport: &dyn PeerRpcTransport,
    store: &ControllerStore,
    batch: &ReplicatedBatch,
    deadline: Instant,
) -> PeerReplicateResult {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return PeerReplicateResult::Unavailable;
    }
    match transport.replicate_batch(peer, batch, REPL_RPC_TIMEOUT.min(remaining)) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            PeerReplicateResult::Accepted { durable_order }
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            PeerReplicateResult::StaleTerm { current_term }
        }
        Ok(ReplicateReply::LogGap {
            last_durable_order, ..
        }) => {
            // Replay missing batches from local 4 MiB catch-up log up to `batch.last_order()`.
            let mut cursor = last_durable_order;
            let target = batch.last_order();
            let mut last_ack = cursor;
            while cursor < target {
                if Instant::now() >= deadline {
                    return PeerReplicateResult::Unavailable;
                }
                let (_, missing, _) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
                if missing.is_empty() {
                    return PeerReplicateResult::Unavailable;
                }
                for mut item in missing {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return PeerReplicateResult::Unavailable;
                    }
                    let ord = item.last_order();
                    // Re-envelope historical entries under the active leader's current term while
                    // preserving each entry's original creation term (`entry.epoch`) and `prev_term`.
                    item.term = batch.term;
                    item.leader = batch.leader;
                    item.leader_commit = batch.leader_commit;
                    match transport.replicate_batch(peer, &item, REPL_RPC_TIMEOUT.min(rem)) {
                        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                            last_ack = durable_order;
                            cursor = ord;
                        }
                        Ok(ReplicateReply::StaleTerm { current_term }) => {
                            return PeerReplicateResult::StaleTerm { current_term };
                        }
                        _ => return PeerReplicateResult::Unavailable,
                    }
                    if cursor >= target {
                        break;
                    }
                }
            }
            PeerReplicateResult::Accepted {
                durable_order: last_ack,
            }
        }
        Err(_) => PeerReplicateResult::Unavailable,
    }
}

pub(super) fn catch_up_peer(
    peer: &ControllerPeerConfig,
    transport: &dyn PeerRpcTransport,
    store: &ControllerStore,
    task: &CatchUpTask,
    should_yield: &impl Fn() -> bool,
) {
    let mut cursor = task.from_order;
    for _ in 0..8 {
        if should_yield() {
            return;
        }
        let (_, missing, has_more) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
        if missing.is_empty() {
            break;
        }
        for mut item in missing {
            if should_yield() {
                return;
            }
            let ord = item.last_order();
            item.term = task.leader_term;
            item.leader = task.leader_id;
            item.leader_commit = task.leader_commit;
            match transport.replicate_batch(peer, &item, REPL_RPC_TIMEOUT) {
                Ok(ReplicateReply::Accepted { .. }) => cursor = ord,
                _ => return,
            }
        }
        if !has_more {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::controller::PeerRole;
    use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
    use std::net::{IpAddr, Ipv4Addr};
    use zeroize::Zeroizing;

    fn issue_ctrl_material(cluster: &str, serial: u64) -> Result<ControllerTlsMaterial> {
        let now = now_secs();
        let (ca_mat, ca_auth) = CaAuthority::generate(cluster, now)?;
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let leaf = ca_auth.sign_leaf(&LeafCertSpec {
            serial,
            role: PeerRole::Controller,
            node_id: "ctrl-1",
            dns_names: &["localhost".to_owned()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        Ok(ControllerTlsMaterial {
            ca_pem: ca_mat.cert_pem.into_bytes(),
            cert_pem: leaf.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
        })
    }

    #[test]
    fn tls_peer_transport_reuses_client_and_rebuilds_on_rotation() -> Result<()> {
        let mat1 = issue_ctrl_material("consensus-peers-test-1", 2)?;
        let tls = Arc::new(ArcSwap::from_pointee(mat1));
        let transport = TlsPeerTransport::new(Arc::clone(&tls));

        let c1 = transport.client()?;
        let c2 = transport.client()?;
        assert!(
            Arc::ptr_eq(&c1, &c2),
            "steady-state calls must reuse the exact same ConsensusPeerClient Arc"
        );

        let mat2 = issue_ctrl_material("consensus-peers-test-2", 3)?;
        tls.store(Arc::new(mat2));

        let c3 = transport.client()?;
        assert!(
            !Arc::ptr_eq(&c1, &c3),
            "rotated ControllerTlsMaterial must trigger immediate ConsensusPeerClient rebuild"
        );
        let c4 = transport.client()?;
        assert!(
            Arc::ptr_eq(&c3, &c4),
            "subsequent steady-state calls must reuse the rebuilt ConsensusPeerClient Arc"
        );
        Ok(())
    }
}
