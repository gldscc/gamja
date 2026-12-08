//! Online Partition Split orchestration and placement allocation via `crates/placement`.
//!
//! Workflow:
//! 1. Determine `split_key` (explicit or via source primary `find_median_split_key`).
//! 2. Allocate a new `ReplicaGroupRecord` for `[split_key, end_key)` via `plan_quorum_group`.
//! 3. Stream initial upper-half snapshot (`export_range_snapshot`) + install on target replicas.
//! 4. Fence source primary to `[start_key, split_key)` (`seal_split_range`), catch up any delta
//!    written before the fence, and seal target replicas (`seal_split_range`).
//! 5. Commit atomic `ControllerCommand::FlipPartitionDirectory` incrementing epoch.
//!    On any post-fence error, automatically roll back the source primary range fence.

use crate::{
    admin_proxy::parse_agent_addr,
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore},
    table_api::authorize_table_schema_peer,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaId, ReplicaRole},
    table::{PartitionDirectorySnapshot, PartitionRange, directory_epoch_mismatch_message},
};
use model::{Error, Result};
use pki::{PeerPrincipal, now_ms};
use placement::{
    MediaClass, TierRole, default_primary_affinity,
    replication::{ReplicaTarget, plan_quorum_group},
};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};
use transport::{SplitPartitionReply, SplitPartitionRequest, TableClient, TableSplitPort};

const SPLIT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SPLIT_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Assign an initial replica group for a new table partition:
/// reuse an active non-erasure Tier 1 quorum group when one exists so initial schema sync
/// always targets the live Primary and failover promotes within that group cleanly;
/// otherwise allocate a new placement group via [`allocate_replica_group`].
pub(crate) fn assign_initial_partition_group(
    store: &ControllerStore,
    now_ms: u64,
) -> Result<(ReplicaGroupRecord, bool)> {
    for group in store.list_replica_groups_arc()? {
        if group.erasure.is_some() || group.members.len() < 2 || group.sub_quorum_fail_closed {
            continue;
        }
        if let Some(leader) = store.find_agent_by_replica_id(group.leader_replica)?
            && leader.node_state == NodeState::Active
            && leader.role == ReplicaRole::Primary
        {
            return Ok(((*group).clone(), false));
        }
    }
    Ok((allocate_replica_group(store, now_ms, &[])?, true))
}

/// Allocate a deterministic Tier 1 quorum `ReplicaGroupRecord` using `crates/placement`.
pub(crate) fn allocate_replica_group(
    store: &ControllerStore,
    now_ms: u64,
    prefer_exclude: &[ReplicaId],
) -> Result<ReplicaGroupRecord> {
    let agents: Vec<Arc<AgentRecord>> = store
        .agents_snapshot()
        .iter()
        .filter(|a| a.role != ReplicaRole::Follower)
        .cloned()
        .collect();
    let all_targets = build_replica_targets(&agents);
    let healthy_nodes: BTreeSet<&str> = all_targets
        .iter()
        .filter(|t| !t.draining && !t.unhealthy)
        .map(|t| t.node.as_str())
        .collect();
    if healthy_nodes.is_empty() {
        return Err(Error::ResourceExhausted(
            "no active healthy agents available for table partition placement".into(),
        ));
    }

    let exclude_set: BTreeSet<ReplicaId> = prefer_exclude.iter().copied().collect();
    let non_excluded: Vec<ReplicaTarget> = all_targets
        .iter()
        .filter(|t| !exclude_set.contains(&t.replica))
        .cloned()
        .collect();
    let non_excluded_nodes: BTreeSet<&str> = non_excluded
        .iter()
        .filter(|t| !t.draining && !t.unhealthy)
        .map(|t| t.node.as_str())
        .collect();

    let targets_are_standalone = |targets: &[ReplicaTarget]| -> bool {
        let mut saw_healthy = false;
        for t in targets.iter().filter(|t| !t.draining && !t.unhealthy) {
            saw_healthy = true;
            if agents
                .iter()
                .find(|a| a.replica_id == t.replica)
                .is_some_and(|a| a.role != ReplicaRole::Standalone)
            {
                return false;
            }
        }
        saw_healthy
    };

    let (chosen_targets, replica_count) = if !non_excluded_nodes.is_empty() {
        let count = if !targets_are_standalone(&non_excluded) && non_excluded_nodes.len() >= 3 {
            3.min(MAX_REPLICAS_PER_GROUP)
        } else {
            1
        };
        (non_excluded.as_slice(), count)
    } else {
        let count = if !targets_are_standalone(&all_targets) && healthy_nodes.len() >= 3 {
            3.min(MAX_REPLICAS_PER_GROUP)
        } else {
            1
        };
        (all_targets.as_slice(), count)
    };

    let group_id = store.allocate_replica_group_id()?;
    let plan = plan_quorum_group(group_id, replica_count, 1, chosen_targets)?;
    let mut members: Vec<ReplicaId> = plan.members.iter().map(|m| m.replica).collect();
    members.sort();

    Ok(ReplicaGroupRecord {
        group_id: plan.group,
        leader_replica: plan.primary,
        term: AuthorityTerm(1),
        members,
        erasure: None,
        last_promotion_ms: now_ms,
        sub_quorum_fail_closed: false,
    })
}

/// Execute an online partition split against live source & target agents, with fence rollback.
pub(crate) fn execute_split_partition(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: SplitPartitionRequest,
) -> std::result::Result<SplitPartitionReply, ProposeError> {
    req.validate()?;
    let _ = consensus.require_leader()?;
    let store = consensus.store();

    let schema = store
        .get_table_by_id(req.table_id)?
        .ok_or(Error::NotFound)?;
    authorize_table_schema_peer(caller.role, &schema, true)?;
    let current_dir = store
        .get_partition_directory(req.table_id)?
        .ok_or(Error::NotFound)?;
    if let Some(expected) = req.expected_epoch
        && current_dir.epoch != expected
    {
        return Err(Error::Conflict(
            directory_epoch_mismatch_message(expected, current_dir.epoch).into(),
        )
        .into());
    }

    let part_idx = current_dir
        .partitions
        .iter()
        .position(|p| p.id == req.partition_id)
        .ok_or(Error::NotFound)?;
    let source_range = current_dir.partitions[part_idx].clone();

    let source_group = store
        .find_replica_group(source_range.group_id)?
        .ok_or(Error::NotFound)?;
    let source_agent = store
        .find_agent_by_replica_id(source_group.leader_replica)?
        .ok_or(Error::NotFound)?;
    let source_addr = parse_agent_addr(&source_agent.rpc_addr)?;
    let source_client = build_table_client(consensus, source_addr)?;

    let split_key = match req.split_key {
        Some(key) => key,
        None => source_client
            .find_median_split_key(
                req.table_id,
                &source_range.start_key,
                source_range.end_key.as_deref(),
            )?
            .ok_or_else(|| {
                Error::Conflict("partition contains fewer than 2 distinct keys to split".into())
            })?,
    };
    validate_split_key(&source_range, &split_key)?;

    let now_ms = now_ms();
    let target_group = allocate_replica_group(store, now_ms, &source_group.members)?;
    let target_clients =
        resolve_group_clients(consensus, store, &target_group, source_group.leader_replica)?;

    // 1. Sync schema and stream upper-half snapshot [split_key, end_key) in <= 4 MiB pages.
    for client in &target_clients {
        client.sync_table_schema(&schema)?;
    }
    stream_range_snapshot(
        &source_client,
        &target_clients,
        req.table_id,
        &split_key,
        source_range.end_key.as_deref(),
    )?;

    // 2. Fence source primary to lower half [start_key, split_key).
    // From this point onward, any failure MUST roll back the source primary range fence!
    source_client.seal_split_range(req.table_id, &source_range.start_key, Some(&split_key))?;

    let commit_result = finish_fenced_split(FencedSplitContext {
        consensus,
        caller,
        now_ms,
        current_dir: &current_dir,
        part_idx,
        source_range: &source_range,
        split_key: &split_key,
        source_client: &source_client,
        target_clients: &target_clients,
        target_group,
    });

    match commit_result {
        Ok(reply) => Ok(reply),
        Err(err) => {
            // Rollback: restore source primary's original [start_key, end_key) range fence.
            let _ = source_client.seal_split_range(
                req.table_id,
                &source_range.start_key,
                source_range.end_key.as_deref(),
            );
            Err(err)
        }
    }
}

struct FencedSplitContext<'a> {
    consensus: &'a ConsensusEngine,
    caller: &'a PeerPrincipal,
    now_ms: u64,
    current_dir: &'a PartitionDirectorySnapshot,
    part_idx: usize,
    source_range: &'a PartitionRange,
    split_key: &'a [u8],
    source_client: &'a TableClient,
    target_clients: &'a [TableClient],
    target_group: ReplicaGroupRecord,
}

fn finish_fenced_split(
    ctx: FencedSplitContext<'_>,
) -> std::result::Result<SplitPartitionReply, ProposeError> {
    let FencedSplitContext {
        consensus,
        caller,
        now_ms,
        current_dir,
        part_idx,
        source_range,
        split_key,
        source_client,
        target_clients,
        target_group,
    } = ctx;
    // 3. Catch up any upper-half delta written before source fence took effect, then seal targets.
    stream_range_snapshot(
        source_client,
        target_clients,
        source_range.table_id,
        split_key,
        source_range.end_key.as_deref(),
    )?;
    for client in target_clients {
        client.seal_split_range(
            source_range.table_id,
            split_key,
            source_range.end_key.as_deref(),
        )?;
    }

    // 4. Construct new PartitionDirectorySnapshot at expected_epoch + 1.
    let new_epoch = current_dir.epoch.saturating_add(1);
    let new_partition_id = consensus.store().allocate_partition_id();

    let lower_partition = PartitionRange {
        id: source_range.id,
        table_id: source_range.table_id,
        start_key: source_range.start_key.clone(),
        end_key: Some(split_key.to_vec()),
        group_id: source_range.group_id,
        epoch: new_epoch,
    };
    let upper_partition = PartitionRange {
        id: new_partition_id,
        table_id: source_range.table_id,
        start_key: split_key.to_vec(),
        end_key: source_range.end_key.clone(),
        group_id: target_group.group_id,
        epoch: new_epoch,
    };

    let mut next_partitions = Vec::with_capacity(current_dir.partitions.len() + 1);
    for (idx, part) in current_dir.partitions.iter().enumerate() {
        if idx == part_idx {
            next_partitions.push(lower_partition.clone());
            next_partitions.push(upper_partition.clone());
        } else {
            next_partitions.push(part.clone());
        }
    }

    let new_directory = PartitionDirectorySnapshot {
        table_id: source_range.table_id,
        epoch: new_epoch,
        partitions: next_partitions,
    };
    new_directory.validate()?;

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: caller.node_id.clone(),
        actor_role: caller.role,
        action: "partition_split".into(),
        target: format!(
            "table={}/partition={}",
            source_range.table_id, source_range.id
        ),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "epoch={}->{} upper_partition={} upper_group={}",
            current_dir.epoch, new_epoch, upper_partition.id, target_group.group_id
        ),
    };

    let outcome = consensus.propose(ControllerCommand::FlipPartitionDirectory {
        table_id: source_range.table_id,
        expected_epoch: current_dir.epoch,
        directory: Box::new(new_directory.clone()),
        replica_groups: vec![target_group],
        audit: Some(Box::new(audit)),
    })?;
    outcome.into_result()?;

    // 5. Reclaim fenced-out [split_key, end_key) rows + index entries + SlabFabric refcounts.
    let _ = source_client.purge_fenced_out_split_range(
        source_range.table_id,
        &source_range.start_key,
        Some(split_key),
    );

    Ok(SplitPartitionReply {
        table_id: source_range.table_id,
        epoch: new_epoch,
        split_key: split_key.to_vec(),
        lower_partition,
        upper_partition,
        directory: new_directory,
    })
}

fn stream_range_snapshot(
    source_client: &TableClient,
    target_clients: &[TableClient],
    table_id: contracts::table::TableId,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> std::result::Result<(), ProposeError> {
    let mut after_key: Option<Vec<u8>> = None;
    loop {
        let (page, next) = source_client.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            after_key.as_deref(),
            SPLIT_PAGE_BYTES,
        )?;
        for client in target_clients {
            client.import_range_snapshot(&page)?;
        }
        match next {
            Some(cursor) => after_key = Some(cursor),
            None => return Ok(()),
        }
    }
}

fn resolve_group_clients(
    consensus: &ConsensusEngine,
    store: &ControllerStore,
    group: &ReplicaGroupRecord,
    source_leader: ReplicaId,
) -> Result<Vec<TableClient>> {
    let mut clients = Vec::with_capacity(group.members.len());
    for replica_id in &group.members {
        if *replica_id == source_leader {
            continue;
        }
        let agent = store
            .find_agent_by_replica_id(*replica_id)?
            .ok_or(Error::NotFound)?;
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        clients.push(build_table_client(consensus, addr)?);
    }
    Ok(clients)
}

pub(crate) fn build_table_client(
    consensus: &ConsensusEngine,
    rpc_addr: SocketAddr,
) -> Result<TableClient> {
    consensus
        .peer_pool()
        .table_client(rpc_addr, SPLIT_RPC_TIMEOUT)
}

fn validate_split_key(range: &PartitionRange, split_key: &[u8]) -> Result<()> {
    if split_key.is_empty() || split_key.len() > contracts::table::MAX_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "split_key must be within 1..=2048 bytes".into(),
        ));
    }
    if split_key <= range.start_key.as_slice() {
        return Err(Error::InvalidArgument(
            "split_key must be strictly greater than partition start_key".into(),
        ));
    }
    if let Some(end) = &range.end_key
        && split_key >= end.as_slice()
    {
        return Err(Error::InvalidArgument(
            "split_key must be strictly less than partition end_key".into(),
        ));
    }
    Ok(())
}

fn build_replica_targets(agents: &[Arc<AgentRecord>]) -> Vec<ReplicaTarget> {
    let mut seen_pools = BTreeSet::new();
    let mut out = Vec::with_capacity(agents.len());
    for agent in agents {
        let candidate_pool = if model::hex::parse_nonzero_u128_lower(&agent.pool_id).is_some()
            && !seen_pools.contains(&agent.pool_id)
        {
            agent.pool_id.clone()
        } else {
            agent.replica_id.to_hex()
        };
        if !seen_pools.insert(candidate_pool.clone()) {
            continue;
        }
        let capacity_bytes = agent
            .last_status
            .as_ref()
            .map(|s| s.disk.capacity_bytes)
            .filter(|&c| c > 0)
            .unwrap_or(100 << 30);
        let unavailable_bytes = agent
            .last_status
            .as_ref()
            .map(|s| s.disk.committed_bytes)
            .unwrap_or(0)
            .min(capacity_bytes);
        let media_class = match agent.media_class.as_deref() {
            Some("nvme") => MediaClass::Nvme,
            Some("hdd") => MediaClass::Hdd,
            _ => MediaClass::default(),
        };
        let tier_role = match agent.tier_role.as_deref() {
            Some("hot") => TierRole::Hot,
            Some("cold") => TierRole::Cold,
            _ => TierRole::default(),
        };
        out.push(ReplicaTarget {
            replica: agent.replica_id,
            pool: candidate_pool,
            node: agent.node_id.clone(),
            zone: agent.zone.clone(),
            rack: (!agent.rack.is_empty()).then(|| agent.rack.clone()),
            backing_devices: Vec::new(),
            capacity_bytes,
            unavailable_bytes,
            weight: 1,
            media_class,
            tier_role,
            labels: agent.labels.clone(),
            primary_affinity: agent
                .primary_affinity
                .unwrap_or_else(default_primary_affinity),
            draining: matches!(agent.node_state, NodeState::Draining | NodeState::Cordoned),
            unhealthy: matches!(
                agent.node_state,
                NodeState::Fenced | NodeState::Maintenance | NodeState::Degraded
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        ControllerConfig, DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES,
    };
    use contracts::replication::ReplicaGroupId;
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    #[test]
    fn build_table_client_reuses_direct_peer_pool_and_rebuilds_on_reload_tls() -> Result<()> {
        let dir = tempdir()?;
        let (gid, rid) = (ReplicaGroupId([12; 16]), ReplicaId([2; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
        let cfg = ControllerConfig {
            cluster_id: "table-split-pool-test".into(),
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
            allow_loopback_hooks: false,
        };

        struct TestCertBundle {
            ca: Vec<u8>,
            cert: Vec<u8>,
            key: Zeroizing<Vec<u8>>,
        }

        let issue_ctrl = |cluster: &str, serial: u64| -> Result<TestCertBundle> {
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
            Ok(TestCertBundle {
                ca: ca_mat.cert_pem.into_bytes(),
                cert: leaf.cert_pem.into_bytes(),
                key: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
            })
        };

        let b1 = issue_ctrl("split-pool-1", 2)?;
        let consensus = ConsensusEngine::new(cfg, store, b1.ca, b1.cert, b1.key)?;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_700));

        let c1 = build_table_client(&consensus, addr)?;
        let c2 = build_table_client(&consensus, addr)?;
        assert!(c1.shares_connection(&c2));

        let b2 = issue_ctrl("split-pool-2", 3)?;
        consensus.reload_tls(b2.ca, b2.cert, b2.key)?;
        let c3 = build_table_client(&consensus, addr)?;
        let c4 = build_table_client(&consensus, addr)?;
        assert!(!c1.shares_connection(&c3));
        assert!(c3.shares_connection(&c4));
        Ok(())
    }
}
