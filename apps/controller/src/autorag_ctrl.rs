//! Control-plane Auto-RAG policy catalog, stats, and DLQ service backed by [`ConsensusEngine`].
//!
//! All API-facing reads ALWAYS return `.masked()` copies so `dense_embed.api_key` is never
//! exposed in plaintext over GET/list/status responses.

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq},
    controller::PeerRole,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use transport::pki::unix_now_ms;

/// Summary returned after replaying pending Auto-RAG DLQ entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagDlqReplayReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
    pub replayed_ids: Vec<String>,
}

/// Synchronous control-plane Auto-RAG catalog service backed by controller Raft state.
pub struct ControllerAutoRagService<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerAutoRagService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            consensus,
            actor: actor.into(),
            actor_role,
        }
    }

    fn map_propose_err(err: ProposeError) -> Error {
        match err {
            ProposeError::NotLeader(_) | ProposeError::NoQuorum(_) => {
                Error::ResourceExhausted("controller leader or quorum unavailable".into())
            }
            ProposeError::Other(e) => e,
        }
    }

    fn audit(&self, now_ms: u64, action: &str, target: &str, detail: String) -> AuditInput {
        AuditInput {
            timestamp_ms: now_ms,
            actor: self.actor.clone(),
            actor_role: self.actor_role,
            action: action.to_owned(),
            target: target.to_owned(),
            confirmation_digest: None,
            outcome: "ok".to_owned(),
            detail,
        }
    }

    /// Persist or update an Auto-RAG indexing policy across controller quorum (returning masked reply).
    pub fn upsert_policy(&self, req: &CreateAutoRagPolicyReq) -> Result<AutoRagStatusReply> {
        req.validate()?;
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "autorag_upsert",
            &req.policy_id,
            format!("bucket={} table={}", req.source_bucket, req.target_table),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::UpsertAutoRagPolicy {
                req: req.clone(),
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        self.get_status(&req.policy_id)
    }

    /// Fetch a masked Auto-RAG policy, cumulative stats, and pending DLQ entries by ID.
    pub fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().get_autorag_status(policy_id)
    }

    /// List all persisted Auto-RAG policies (always masked) with stats and DLQ entries.
    pub fn list_statuses(
        &self,
        source_bucket: Option<&str>,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagStatusReply>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        let mut items = self.consensus.store().list_autorag_statuses()?;
        if let Some(bucket) = source_bucket.filter(|s| !s.is_empty()) {
            items.retain(|item| item.policy.source_bucket == bucket);
        }
        if let Some(pid) = policy_id.filter(|s| !s.is_empty()) {
            items.retain(|item| item.policy.policy_id == pid);
        }
        Ok(items)
    }

    /// Delete an Auto-RAG policy, its stats, and its DLQ entries across controller quorum.
    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "autorag_delete",
            policy_id,
            "deleted Auto-RAG policy".to_owned(),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::DeleteAutoRagPolicy {
                policy_id: policy_id.to_owned(),
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(())
    }

    /// List pending Auto-RAG DLQ entries, optionally filtered by `policy_id`.
    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        self.consensus
            .require_readable_quorum()
            .map_err(Self::map_propose_err)?;
        self.consensus.store().list_autorag_dlq(policy_id)
    }

    /// Record cumulative Auto-RAG stats and/or DLQ entries across controller quorum.
    pub fn record_status(
        &self,
        stats: Option<AutoRagStats>,
        upsert_dlq: Vec<AutoRagDlqEntry>,
    ) -> Result<()> {
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let target = stats
            .as_ref()
            .map(|s| s.policy_id.as_str())
            .or_else(|| upsert_dlq.first().map(|e| e.policy_id.as_str()))
            .unwrap_or("autorag");
        let audit = self.audit(
            unix_now_ms(),
            "autorag_status_record",
            target,
            format!("dlq_items={}", upsert_dlq.len()),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::RecordAutoRagStatus {
                stats,
                upsert_dlq,
                audit: Some(audit),
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;
        Ok(())
    }

    /// Replay pending Auto-RAG DLQ entries (optionally scoped to `policy_id` or `entry_id`).
    pub fn replay_dlq(
        &self,
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<AutoRagDlqReplayReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument("replay limit must be >= 1"));
        }
        self.consensus
            .require_leader()
            .map_err(Self::map_propose_err)?;
        let before = self.list_dlq(policy_id)?;
        let matched: Vec<String> = before
            .into_iter()
            .filter(|e| entry_id.is_none_or(|wanted| e.entry_id == wanted))
            .take(limit.clamp(1, 256))
            .map(|e| e.entry_id)
            .collect();

        let now_ms = unix_now_ms();
        let audit = self.audit(
            now_ms,
            "autorag_dlq_replay",
            policy_id.unwrap_or("all"),
            format!("replayed={} entry_id={:?}", matched.len(), entry_id),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::ReplayAutoRagDlq {
                policy_id: policy_id.map(str::to_owned),
                entry_id: entry_id.map(str::to_owned),
                limit,
                now_ms,
                audit,
            })
            .map_err(Self::map_propose_err)?;
        outcome.into_result()?;

        let count = matched.len();
        Ok(AutoRagDlqReplayReport {
            attempted: count,
            recovered: count,
            still_failing: 0,
            replayed_ids: matched,
        })
    }
}
