use super::{
    AUDIT_LOG, AgentsSnapshot, CLIENT_DEDUP_TABLE, ControllerStore, ISSUED_CERTS_TABLE,
    PartitionDirectory, TableCatalog, commands::ClientDedupRecord, read_raft_meta_in_read,
};
use crate::{
    audit::{list_audit_entries, verify_stored_audit_chain},
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, AuditEntry, ClusterMapEpoch, JoinTokenSummary, PlacementPolicyRecord,
        ReplicaGroupRecord, TopologyDelta,
    },
    replication::{ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, PartitionId, TableId, TableSchema},
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

impl ControllerStore {
    pub fn get_ca_root(&self) -> Result<Option<Arc<CaRootRecord>>> {
        Ok(self.snapshot.load().topology.ca_root.clone())
    }

    pub fn get_issued_cert(&self, serial: u64) -> Result<Option<IssuedCertRecord>> {
        let tx = self.db.begin_read()?;
        ISSUED_CERTS_TABLE.get_read(&tx, &serial.to_be_bytes())
    }

    pub fn get_client_dedup(&self, request_id: &str) -> Result<Option<ClientDedupRecord>> {
        let tx = self.db.begin_read()?;
        CLIENT_DEDUP_TABLE.get_read(&tx, request_id.as_bytes())
    }

    #[cfg(test)]
    pub fn client_dedup_count(&self) -> Result<u64> {
        let tx = self.db.begin_read()?;
        let tbl = tx.open_table(CLIENT_DEDUP_TABLE.def())?;
        tbl.len()
    }

    pub fn get_join_token(&self, token_id: &[u8; 16]) -> Result<Option<Arc<JoinTokenRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .join_tokens
            .get(token_id)
            .cloned())
    }

    pub fn list_join_tokens(&self) -> Result<Vec<Arc<JoinTokenSummary>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .join_token_summaries
            .values()
            .cloned()
            .collect())
    }

    #[cfg(test)]
    pub fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .agents_sorted
            .values()
            .map(|a| (**a).clone())
            .collect())
    }

    /// Zero-allocation immutable snapshot handle over all registered agents in deterministic
    /// `(node_id, replica_id)` ascending order.
    pub fn agents_snapshot(&self) -> AgentsSnapshot {
        AgentsSnapshot::new(self.snapshot.load().topology.agents_sorted.clone())
    }

    pub fn find_agent_by_node_id(&self, node_id: &str) -> Result<Option<Arc<AgentRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .topology
            .agents_by_node
            .get(node_id)
            .and_then(|rid| snap.topology.agents_by_replica.get(rid))
            .cloned())
    }

    pub fn find_agent_by_replica_id(
        &self,
        replica_id: ReplicaId,
    ) -> Result<Option<Arc<AgentRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .agents_by_replica
            .get(&replica_id)
            .cloned())
    }

    pub fn find_replica_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<Option<Arc<ReplicaGroupRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .get(&group_id)
            .cloned())
    }

    #[cfg(test)]
    pub fn list_replica_groups(&self) -> Result<Vec<ReplicaGroupRecord>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .values()
            .map(|g| (**g).clone())
            .collect())
    }

    pub fn list_replica_groups_arc(&self) -> Result<Vec<Arc<ReplicaGroupRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .values()
            .cloned()
            .collect())
    }

    pub fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(Vec<AuditEntry>, u64, [u8; 32], bool)> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        let (entries, has_more) = list_audit_entries(&table, after_seq, limit)?;
        Ok((entries, meta.audit_head_seq, meta.audit_head_hash, has_more))
    }

    /// Verify the entire persisted BLAKE3 hash-chained `audit_log` table end-to-end.
    pub fn verify_full_audit_chain(&self) -> Result<usize> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        verify_stored_audit_chain(&table, meta.audit_head_seq, meta.audit_head_hash)
    }

    pub fn token_and_cert_counts(&self, now_ms: u64) -> Result<(usize, usize)> {
        let snap = self.snapshot.load();
        let active_tokens = snap
            .topology
            .join_tokens
            .values()
            .filter(|rec| rec.is_active(now_ms))
            .count();
        Ok((active_tokens, snap.topology.issued_certs_count))
    }

    /// Wait-free `Arc` handle to the full `TableCatalog`.
    pub fn table_catalog(&self) -> Arc<TableCatalog> {
        Arc::clone(&self.snapshot.load().catalog.table_catalog)
    }

    /// Wait-free `Arc` handle to the full `PartitionDirectory`.
    pub fn partition_directory(&self) -> Arc<PartitionDirectory> {
        Arc::clone(&self.snapshot.load().catalog.partition_directory)
    }

    pub fn get_table_by_name(&self, name: &str) -> Result<Option<TableSchema>> {
        Ok(self
            .snapshot
            .load()
            .catalog
            .table_catalog
            .tables
            .get(name)
            .map(|s| (**s).clone()))
    }

    pub fn get_table_by_id(&self, table_id: TableId) -> Result<Option<TableSchema>> {
        let snap = self.snapshot.load();
        Ok(snap
            .catalog
            .table_catalog
            .table_ids
            .get(&table_id)
            .and_then(|name| snap.catalog.table_catalog.tables.get(name.as_ref()))
            .map(|s| (**s).clone()))
    }

    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        Ok(self
            .snapshot
            .load()
            .catalog
            .table_catalog
            .tables
            .values()
            .map(|s| (**s).clone())
            .collect())
    }

    pub fn list_tables_page(
        &self,
        exclusive_start: Option<&str>,
        limit: usize,
        scope: transport::ListTablesScope,
    ) -> Result<(Vec<TableSchema>, bool)> {
        let snap = self.snapshot.load();
        let base_iter = match exclusive_start {
            Some(start) => snap.catalog.table_catalog.tables.range_from(start),
            None => snap.catalog.table_catalog.tables.iter(),
        };
        let mut iter = base_iter.map(|(_, t)| t).filter(|t| {
            let in_scope = match scope {
                transport::ListTablesScope::UserOnly => !t.is_platform_managed(),
                transport::ListTablesScope::PlatformOnly => t.is_platform_managed(),
                transport::ListTablesScope::All => true,
            };
            in_scope && exclusive_start.is_none_or(|start| t.name.as_str() > start)
        });
        let page: Vec<TableSchema> = iter.by_ref().take(limit).map(|t| (**t).clone()).collect();
        let has_more = iter.next().is_some();
        Ok((page, has_more))
    }

    pub fn get_partition_directory(
        &self,
        table_id: TableId,
    ) -> Result<Option<PartitionDirectorySnapshot>> {
        Ok(self
            .snapshot
            .load()
            .catalog
            .partition_directory
            .partitions
            .get(&table_id)
            .map(|d| (**d).clone()))
    }

    pub fn get_table_split_op(&self, table_id: TableId) -> Option<crate::store::TableSplitOp> {
        self.snapshot
            .load()
            .catalog
            .split_ops
            .get(&table_id)
            .map(|op| (**op).clone())
    }

    pub fn list_table_split_ops(&self) -> Vec<crate::store::TableSplitOp> {
        self.snapshot
            .load()
            .catalog
            .split_ops
            .values()
            .map(|op| (**op).clone())
            .collect()
    }

    pub fn allocate_split_op_id(&self) -> u64 {
        let snap = self.snapshot.load();
        let max_active = snap
            .catalog
            .split_ops
            .values()
            .map(|op| op.op_id)
            .max()
            .unwrap_or(0);
        snap.topology
            .meta
            .revision
            .max(max_active)
            .saturating_add(1)
            .max(1)
    }

    pub fn allocate_table_id(&self) -> TableId {
        let snap = self.snapshot.load();
        let max_existing = snap
            .catalog
            .table_catalog
            .table_ids
            .last_key_value()
            .map_or(0, |(id, _)| id.get());
        TableId(
            snap.topology
                .meta
                .next_table_id
                .max(max_existing.saturating_add(1))
                .max(1),
        )
    }

    pub fn allocate_partition_id(&self) -> PartitionId {
        let snap = self.snapshot.load();
        let max_existing = snap
            .catalog
            .partition_directory
            .partitions
            .values()
            .flat_map(|d| d.partitions.iter().map(|p| p.id.get()))
            .max()
            .unwrap_or(0);
        PartitionId(
            snap.topology
                .meta
                .next_partition_id
                .max(max_existing.saturating_add(1))
                .max(1),
        )
    }

    pub fn allocate_replica_group_id(&self) -> Result<ReplicaGroupId> {
        let snap = self.snapshot.load();
        for _ in 0..16 {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| {
                Error::OutcomeUnknown("failed to generate random replica group ID".into())
            })?;
            let id = ReplicaGroupId(bytes);
            if bytes != [0u8; 16] && !snap.topology.replica_groups.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(Error::OutcomeUnknown(
            "failed to allocate unique replica group ID".into(),
        ))
    }

    pub fn get_placement_policy(
        &self,
        policy_id: &str,
    ) -> Result<Option<Arc<PlacementPolicyRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .placement_policies
            .get(policy_id)
            .cloned())
    }

    pub fn list_placement_policies(&self) -> Result<Vec<Arc<PlacementPolicyRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .placement_policies
            .values()
            .cloned()
            .collect())
    }

    /// Wait-free incremental `TopologyDelta` lookup (or `requires_full_resync` + `ClusterMapEpoch`
    /// fallback when `since_revision == 0` or `since_revision` fell out of the bounded ring).
    pub fn watch_topology_delta(
        &self,
        since_revision: u64,
        max_delta_entries: Option<usize>,
        merged_agents: &[Arc<AgentRecord>],
    ) -> (u64, u64, Option<TopologyDelta>, Option<ClusterMapEpoch>) {
        let snap = self.snapshot.load();
        let current_rev = snap.topology.meta.revision;
        let epoch = snap.topology.meta.cluster_epoch.max(1);

        if since_revision >= current_rev {
            let empty_delta = TopologyDelta {
                from_revision: current_rev,
                to_revision: current_rev,
                epoch,
                ..TopologyDelta::default()
            };
            return (current_rev, epoch, Some(empty_delta), None);
        }

        let oldest_from = snap
            .topology
            .delta_ring
            .entries
            .first_key_value()
            .map(|(_, d)| d.from_revision);
        let ring_covers = since_revision > 0 && oldest_from.is_some_and(|f| since_revision >= f);

        if ring_covers {
            let cap = max_delta_entries.unwrap_or(usize::MAX).max(1);
            let mut upserted_agents: BTreeMap<ReplicaId, AgentRecord> = BTreeMap::new();
            let mut removed_agents: BTreeSet<ReplicaId> = BTreeSet::new();
            let mut upserted_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord> = BTreeMap::new();
            let mut removed_groups: BTreeSet<ReplicaGroupId> = BTreeSet::new();
            let mut unavailable_replicas: BTreeSet<ReplicaId> = BTreeSet::new();
            let mut to_revision = since_revision;
            let mut last_epoch = epoch;
            let mut taken = 0usize;

            let merged_map: BTreeMap<ReplicaId, &AgentRecord> = merged_agents
                .iter()
                .map(|a| (a.replica_id, a.as_ref()))
                .collect();

            for (_, d) in snap
                .topology
                .delta_ring
                .entries
                .range_from(&(since_revision.saturating_add(1)))
            {
                if d.to_revision <= since_revision {
                    continue;
                }
                if taken >= cap {
                    break;
                }
                taken += 1;
                to_revision = d.to_revision;
                last_epoch = d.epoch;
                for rid in &d.removed_agents {
                    upserted_agents.remove(rid);
                    removed_agents.insert(*rid);
                }
                for a in &d.upserted_agents {
                    removed_agents.remove(&a.replica_id);
                    let rec = merged_map
                        .get(&a.replica_id)
                        .map_or_else(|| a.clone(), |m| (*m).clone());
                    upserted_agents.insert(a.replica_id, rec);
                }
                for gid in &d.removed_groups {
                    upserted_groups.remove(gid);
                    removed_groups.insert(*gid);
                }
                for g in &d.upserted_groups {
                    removed_groups.remove(&g.group_id);
                    upserted_groups.insert(g.group_id, g.clone());
                }
                for rid in &d.unavailable_replicas {
                    unavailable_replicas.insert(*rid);
                }
            }

            let delta = TopologyDelta {
                from_revision: since_revision,
                to_revision,
                epoch: last_epoch,
                upserted_agents: upserted_agents.into_values().collect(),
                removed_agents: removed_agents.into_iter().collect(),
                upserted_groups: upserted_groups.into_values().collect(),
                removed_groups: removed_groups.into_iter().collect(),
                unavailable_replicas: unavailable_replicas.into_iter().collect(),
                requires_full_resync: false,
            };
            return (to_revision, last_epoch, Some(delta), None);
        }

        // Ring overflow or initial since_revision == 0 -> full ClusterMapEpoch resync!
        let unavailable_replicas: Vec<ReplicaId> = merged_agents
            .iter()
            .filter(|a| matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
            .map(|a| a.replica_id)
            .collect();
        let full = ClusterMapEpoch {
            epoch,
            revision: current_rev,
            min_term: epoch,
            agents: merged_agents.iter().map(|a| (**a).clone()).collect(),
            unavailable_replicas,
        };
        let overflow_delta = TopologyDelta {
            from_revision: since_revision,
            to_revision: current_rev,
            epoch,
            requires_full_resync: true,
            ..TopologyDelta::default()
        };
        (current_rev, epoch, Some(overflow_delta), Some(full))
    }
}
