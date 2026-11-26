use super::{
    AGENTS, AUDIT_LOG, CA_ROOT_KEY, CA_STATE, ControllerStore, ISSUED_CERTS, JOIN_TOKENS,
    PLACEMENTS, REPLICA_GROUPS, encode, placement_key, read_raft_meta_in_read,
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
        let tx = self.db.begin_read()?;
        let table = tx.open_table(CA_STATE)?;
        let Some(val) = table.get(CA_ROOT_KEY)? else {
            return Ok(None);
        };
        let rec: CaRootRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt ca_state root record".into()))?;
        Ok(Some(rec))
    }

    pub fn get_join_token(&self, token_id: &[u8; 16]) -> Result<Option<JoinTokenRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(JOIN_TOKENS)?;
        let Some(val) = table.get(token_id.as_slice())? else {
            return Ok(None);
        };
        let rec: JoinTokenRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
        Ok(Some(rec))
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenSummary>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(JOIN_TOKENS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: JoinTokenRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            out.push(rec.summary());
        }
        out.sort_by_key(|s| (s.created_at_ms, s.token_id));
        Ok(out)
    }

    pub fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(AGENTS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: AgentRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
            out.push(rec);
        }
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(out)
    }

    pub fn find_agent_by_node_id(&self, node_id: &str) -> Result<Option<AgentRecord>> {
        let agents = self.list_agents()?;
        Ok(agents.into_iter().find(|a| a.node_id == node_id))
    }

    pub fn find_agent_by_replica_id(&self, replica_id: ReplicaId) -> Result<Option<AgentRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(AGENTS)?;
        let Some(val) = table.get(replica_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let rec: AgentRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt agents record".into()))?;
        Ok(Some(rec))
    }

    pub fn find_replica_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<Option<ReplicaGroupRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(REPLICA_GROUPS)?;
        let Some(val) = table.get(group_id.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
            .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
        Ok(Some(rec))
    }

    pub fn list_replica_groups(&self) -> Result<Vec<ReplicaGroupRecord>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(REPLICA_GROUPS)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec: ReplicaGroupRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt replica_groups record".into()))?;
            out.push(rec);
        }
        out.sort_by_key(|g| g.group_id);
        Ok(out)
    }

    pub fn authorize_placement(&self, placement: &Placement) -> Result<()> {
        placement.validate()?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(PLACEMENTS)?;
        let key = placement_key(placement);
        let expected = encode(placement)?;
        if table
            .get(key.as_slice())?
            .as_ref()
            .map(|entry| entry.value())
            != Some(expected.as_slice())
        {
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
        let tx = self.db.begin_read()?;
        let tokens = tx.open_table(JOIN_TOKENS)?;
        let mut active_tokens = 0usize;
        for row in tokens.iter()? {
            let (_, val) = row?;
            let rec: JoinTokenRecord = serde_json::from_slice(val.value())
                .map_err(|_| Error::Corruption("corrupt join_tokens record".into()))?;
            if rec.is_active(now_ms) {
                active_tokens += 1;
            }
        }
        let certs = tx.open_table(ISSUED_CERTS)?;
        let issued_certs = certs.len()? as usize;
        Ok((active_tokens, issued_certs))
    }
}
