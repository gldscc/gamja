//! Tier-2 [`HumanApprovalCard`] approval/rejection execution and BLAKE3 audit recording.

use super::{
    ApprovedCardExecution, AutopilotEngine, AutopilotError,
    tier2_review::format_review_audit_detail,
};
use crate::{
    audit::AuditLog,
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard},
};

impl AutopilotEngine {
    /// Approve a pending Tier-2 [`HumanApprovalCard`], execute it on the backend, and record human audit.
    pub async fn approve_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let audit_actor = AuditLog::human_actor(human_user);
        self.execute_card_approval(
            card_id,
            human_user,
            &audit_actor,
            "approved by human operator",
            "approved_by_human",
            None,
            now_ms,
        )
        .await
    }

    /// Approve a pending Tier-2 [`HumanApprovalCard`] under an explicit actor identity
    /// (e.g., `decision-ai:openrouter:<model>`), execute it on the backend, and record BLAKE3 audit.
    pub async fn approve_card_with_actor(
        &mut self,
        card_id: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let status_label = if actor.starts_with("decision-ai:") {
            "auto_approved_by_decision_ai"
        } else {
            "approved_by_actor"
        };
        let detail = self.build_card_audit_detail(card_id, reason);
        self.execute_card_approval(
            card_id,
            actor,
            actor,
            reason,
            status_label,
            Some(detail),
            now_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_card_approval(
        &mut self,
        card_id: &str,
        decided_by: &str,
        audit_actor: &str,
        reason: &str,
        audit_status: &str,
        audit_detail: Option<String>,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let idx = self.find_pending_card(card_id)?;
        let action = self.cards[idx].action.clone();
        let result = match &action {
            crate::policy::Tier2Action::RestoreWormSnapshot { .. } => {
                self.backend.restore_worm_snapshot(&action).await
            }
            _ => self.backend.execute_tier2_approved(&action).await,
        }
        .map_err(AutopilotError::Backend)?;

        let card = &mut self.cards[idx];
        card.status = ApprovalCardStatus::Approved;
        card.decided_at_ms = Some(now_ms);
        card.decided_by = Some(decided_by.to_owned());
        card.decision_reason = Some(reason.to_owned());
        let action_name = card.action_name.clone();
        self.decision
            .sync_card_status(card_id, ApprovalCardStatus::Approved);

        self.append_card_audit(
            now_ms,
            audit_actor,
            &action_name,
            audit_status,
            audit_detail,
        );

        Ok(ApprovedCardExecution {
            card: self.cards[idx].clone(),
            execution_result: result,
        })
    }

    /// Reject a pending Tier-2 [`HumanApprovalCard`] and record human rejection in BLAKE3 audit log.
    pub fn reject_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let audit_actor = AuditLog::human_actor(human_user);
        self.execute_card_rejection(
            card_id,
            human_user,
            &audit_actor,
            reason,
            "rejected_by_human",
            None,
            now_ms,
        )
    }

    /// Reject a pending Tier-2 [`HumanApprovalCard`] under an explicit actor identity
    /// (e.g., `decision-ai:openrouter:<model>`) and record BLAKE3 audit metadata.
    pub fn reject_card_with_actor(
        &mut self,
        card_id: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let status_label = if actor.starts_with("decision-ai:") {
            "rejected_by_decision_ai"
        } else {
            "rejected_by_actor"
        };
        let detail = self.build_card_audit_detail(card_id, reason);
        self.execute_card_rejection(
            card_id,
            actor,
            actor,
            reason,
            status_label,
            Some(detail),
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_card_rejection(
        &mut self,
        card_id: &str,
        decided_by: &str,
        audit_actor: &str,
        reason: &str,
        audit_status: &str,
        audit_detail: Option<String>,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let idx = self.find_pending_card(card_id)?;
        let card = &mut self.cards[idx];
        card.status = ApprovalCardStatus::Rejected;
        card.decided_at_ms = Some(now_ms);
        card.decided_by = Some(decided_by.to_owned());
        card.decision_reason = Some(reason.to_owned());
        let action_name = card.action_name.clone();
        self.decision
            .sync_card_status(card_id, ApprovalCardStatus::Rejected);

        self.append_card_audit(
            now_ms,
            audit_actor,
            &action_name,
            audit_status,
            audit_detail,
        );

        Ok(self.cards[idx].clone())
    }

    fn find_pending_card(&self, card_id: &str) -> Result<usize, AutopilotError> {
        let idx = self
            .cards
            .iter()
            .position(|c| c.card_id == card_id)
            .ok_or_else(|| AutopilotError::CardNotFound(card_id.to_owned()))?;
        if self.cards[idx].status != ApprovalCardStatus::Pending {
            return Err(AutopilotError::CardAlreadyDecided(card_id.to_owned()));
        }
        Ok(idx)
    }

    fn append_card_audit(
        &mut self,
        now_ms: u64,
        audit_actor: &str,
        action_name: &str,
        audit_status: &str,
        audit_detail: Option<String>,
    ) {
        match audit_detail {
            Some(detail) => {
                self.audit.append_with_detail(
                    now_ms,
                    audit_actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    audit_status,
                    detail,
                );
            }
            None => {
                self.audit.append(
                    now_ms,
                    audit_actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    audit_status,
                );
            }
        }
    }

    fn build_card_audit_detail(&self, card_id: &str, fallback_reason: &str) -> String {
        if let Some(card) = self.cards.iter().find(|c| c.card_id == card_id)
            && let Some(review) = &card.ai_review
        {
            let hash = card
                .dossier
                .as_ref()
                .map(|d| d.evidence_hash.as_str())
                .unwrap_or(review.evidence_hash.as_str());
            return format_review_audit_detail(hash, review, None);
        }
        if let Some(card) = self.cards.iter().find(|c| c.card_id == card_id)
            && let Some(dossier) = &card.dossier
        {
            return format!(
                "evidence_hash={} reasoning={fallback_reason}",
                dossier.evidence_hash
            );
        }
        format!("reasoning={fallback_reason}")
    }
}
