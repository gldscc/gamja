use super::{
    AUDIT_LOG, ControllerStore, placement_key, placement_key_parts, read_raft_meta_in_read,
};
use crate::{
    audit::{list_audit_entries, verify_stored_audit_chain},
    ca::{CaRootRecord, JoinTokenRecord},
};
use contracts::{
    controller::{AgentRecord, AuditEntry, JoinTokenSummary, ReplicaGroupRecord},
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use transport::control::Placement;

impl ControllerStore {
    pub fn get_ca_root(&self) -> Result<Option<CaRootRecord>> {
        Ok(self.snapshot.load().ca_root.clone())
    }

    pub fn get_join_token(&self, token_id: &[u8; 16]) -> Result<Option<JoinTokenRecord>> {
        Ok(self.snapshot.load().join_tokens.get(token_id).cloned())
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        Ok(self.snapshot.load().join_token_summaries.clone())
    }

    pub fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        Ok(self.snapshot.load().agents_sorted.clone())
    }

    pub fn find_agent_by_node_id(&self, node_id: &str) -> Result<Option<AgentRecord>> {
        Ok(self.snapshot.load().agents_by_node.get(node_id).cloned())
    }

    pub fn find_agent_by_replica_id(&self, replica_id: ReplicaId) -> Result<Option<AgentRecord>> {
        Ok(self
            .snapshot
            .load()
            .agents_by_replica
            .get(&replica_id)
            .cloned())
    }

    pub fn find_replica_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<Option<ReplicaGroupRecord>> {
        Ok(self.snapshot.load().replica_groups.get(&group_id).cloned())
    }

    pub fn list_replica_groups(&self) -> Result<Vec<ReplicaGroupRecord>> {
        Ok(self
            .snapshot
            .load()
            .replica_groups
            .values()
            .cloned()
            .collect())
    }

    pub fn get_placement(
        &self,
        gateway_pool: [u8; 16],
        dataset: u64,
        shard: u32,
    ) -> Result<Option<Placement>> {
        let key = placement_key_parts(gateway_pool, dataset, shard);
        Ok(self.snapshot.load().placements.get(&key).cloned())
    }

    pub fn list_placements(&self) -> Result<Vec<Placement>> {
        Ok(self.snapshot.load().placements.values().cloned().collect())
    }

    pub fn authorize_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let key = placement_key(placement);
        if self.snapshot.load().placements.get(&key) != Some(placement) {
            return Err(Error::Conflict(
                "controller has no matching approved placement".into(),
            ));
        }
        Ok(())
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
            .join_tokens
            .values()
            .filter(|rec| rec.is_active(now_ms))
            .count();
        Ok((active_tokens, snap.issued_certs_count))
    }
}
