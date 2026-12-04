use super::super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::{ReplicationConfig, ReplicationPeer, ReplicationRole};
use contracts::{
    agent::{PromotePeer, PromoteTermReply, PromoteTermRequest, StepDownReply, StepDownRequest},
    replication::{AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest},
};
use model::{Error, Result};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
    thread,
    time::Duration,
};

impl ReplicationCluster {
    pub fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument("step-down group_id mismatch".into()));
        }
        let coord = self.require_active_primary()?;
        let (fenced_term, final_order) = coord.planned_step_down(
            req.expected_term,
            Duration::from_millis(req.drain_timeout_ms),
        )?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    /// Complete Tier 1 promotion & fencing handshake:
    /// 1. Resolve quorum peer endpoints (from `req.peers` or configured quorum peers).
    /// 2. Execute `FetchLog` catch-up from surviving peers if local order < `min_required_order`.
    /// 3. Persist `ReplMeta.term = new_term` and verify `durable_order >= min_required_order`.
    /// 4. Build `QuorumCoordinator` at `new_term` and execute `ReadFence(new_term)` across quorum
    ///    (fencing any returning stale Primary); fail closed without switching role if quorum fails.
    /// 5. ONLY after `ReadFence` + catch-up succeed, attach/switch `Runtime` quorum and flip role
    ///    to `Primary` (caller then wakes immediate heartbeat to `gamja-controller`).
    pub fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument(
                "promote_term group_id mismatch".into(),
            ));
        }
        let _promote_guard = self.locks.promote_lock.lock();

        let existing_peers = self.role.role_state.load().peers.clone();
        let quorum_endpoints = self.resolve_promote_peers(&req, &existing_peers)?;

        // 1. Pull missing log entries from surviving peers BEFORE advancing local term.
        if self.engines.applier.applied_order() < req.min_required_order {
            let mut catchup_peers = quorum_endpoints.clone();
            for existing in &existing_peers {
                if existing.config.quorum
                    && !catchup_peers
                        .iter()
                        .any(|p| p.config.replica_id == existing.config.replica_id)
                {
                    catchup_peers.push(existing.clone());
                }
            }
            for _round in 0..4 {
                let before = self.engines.applier.applied_order();
                if before >= req.min_required_order {
                    break;
                }
                for peer in &catchup_peers {
                    let _ = self.engines.applier.catch_up_from(peer.client.as_ref());
                    if self.engines.applier.applied_order() >= req.min_required_order {
                        break;
                    }
                }
                if self.engines.applier.applied_order() == before {
                    break;
                }
            }
        }

        // 2. Persist `ReplMeta.term = new_term` and enforce `durable_order >= min_required_order`.
        let durable_order = self
            .engines
            .applier
            .promote_to_term(req.new_term, req.min_required_order)?;

        // 3. Connect `QuorumCoordinator` at `new_term` and execute quorum `ReadFence(new_term)`.
        let quorum_peers: Vec<QuorumPeer> = quorum_endpoints
            .iter()
            .map(|peer| QuorumPeer {
                replica: peer.config.replica_id,
                node: peer.config.node.clone(),
                client: peer.client.clone(),
            })
            .collect();
        let mut quorum_cfg = QuorumConfig::new(
            self.meta.config.group_id,
            self.meta.config.replica_id,
            req.new_term,
        );
        quorum_cfg.rpc_timeout = self.meta.config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            quorum_peers,
            self.engines.state.clone(),
            self.engines.catchup.clone(),
            self.engines.runtime.last_order(),
            AuthorityTerm(self.engines.runtime.last_term()),
        )?;

        if let Err(err) = coord.read_fence(durable_order) {
            // Fail closed: do NOT flip role or attach coordinator if quorum ReadFence failed!
            coord.shutdown();
            return Err(err);
        }

        // 4. Quorum ReadFence + catch-up succeeded -> switch Runtime quorum and flip to Primary!
        self.engines.applier.attach_coordinator(&coord);
        let prev_rt_coord = self.engines.runtime.replace_quorum(coord.clone());
        let prev_role_coord = {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            let mut next_peers: Vec<PeerEndpoint> = next
                .peers
                .iter()
                .filter(|p| !p.config.quorum)
                .cloned()
                .collect();
            next_peers.extend(quorum_endpoints);
            next.peers = next_peers;
            let prev = next.coordinator.replace(coord);
            self.role.role_state.store(Arc::new(next));
            prev
        };
        if let Some(old) = prev_role_coord {
            self.retire_coordinator(old);
        }
        if let Some(old) = prev_rt_coord {
            self.retire_coordinator(old);
        }

        Ok(PromoteTermReply {
            term: req.new_term,
            leader: self.meta.config.replica_id,
            durable_order,
        })
    }

    fn resolve_promote_peers(
        &self,
        req: &PromoteTermRequest,
        existing_peers: &[PeerEndpoint],
    ) -> Result<Vec<PeerEndpoint>> {
        if !req.force_subquorum && req.peers.is_empty() {
            return Ok(existing_peers
                .iter()
                .filter(|p| p.config.quorum)
                .cloned()
                .collect());
        }
        let tls_guard = self.control.tls.load();
        let tls_tuple = tls_guard
            .as_ref()
            .map(|t| (t.ca.as_slice(), t.cert.as_slice(), t.key.as_slice()));
        let bearer = self.control.bearer.as_deref().map(String::as_str);

        let mut out = Vec::with_capacity(req.peers.len());
        for promote_peer in &req.peers {
            if promote_peer.replica == self.meta.config.replica_id {
                continue;
            }
            let addr = parse_promote_peer_addr(promote_peer)?;
            if let Some(existing) = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica && p.config.address == addr)
            {
                let mut cloned = existing.clone();
                cloned.config.quorum = true;
                out.push(cloned);
                continue;
            }
            let base = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica);
            let peer_cfg = ReplicationPeer {
                replica_id: promote_peer.replica,
                node: promote_peer.node.clone(),
                rack: base.and_then(|b| b.config.rack.clone()),
                pool: base.and_then(|b| b.config.pool.clone()),
                address: addr,
                quorum: true,
                backing_devices: base
                    .map(|b| b.config.backing_devices.clone())
                    .unwrap_or_default(),
                capacity_bytes: base.map_or(100 << 30, |b| b.config.capacity_bytes),
                unavailable_bytes: base.map_or(0, |b| b.config.unavailable_bytes),
                weight: base.map_or(1, |b| b.config.weight),
                draining: false,
                unhealthy: false,
            };
            let client =
                Arc::new(peer_cfg.connect(self.meta.config.rpc_timeout(), tls_tuple, bearer)?);
            out.push(PeerEndpoint {
                config: peer_cfg,
                client,
            });
        }
        Ok(out)
    }
}

pub(in crate::lifecycle) fn probe_higher_peer_term(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    read_order: u64,
) -> Option<AuthorityTerm> {
    let quorum_peers: Vec<&PeerEndpoint> = peers.iter().filter(|p| p.config.quorum).collect();
    if quorum_peers.is_empty() {
        return None;
    }
    let req = ReadFenceRequest {
        group: config.group_id,
        term: AuthorityTerm(config.term),
        leader: config.replica_id,
        read_order,
    };
    thread::scope(|scope| {
        let handles: Vec<_> = quorum_peers
            .iter()
            .map(|peer| {
                let client = peer.client.clone();
                scope.spawn(move || match client.read_fence(req) {
                    Ok(ReadFenceReply::StaleTerm { current_term })
                        if current_term > AuthorityTerm(config.term) =>
                    {
                        Some(current_term)
                    }
                    _ => None,
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .max()
    })
}

fn parse_promote_peer_addr(peer: &PromotePeer) -> Result<SocketAddr> {
    peer.rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            peer.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        })
        .ok_or(Error::InvalidArgument(
            "invalid promote peer rpc_addr".into(),
        ))
}
