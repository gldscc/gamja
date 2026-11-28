//! Decision AI Tier-2 OpenRouter JSON review, circuit-breaker gating, and safe fallbacks.

use super::AutopilotEngine;
use crate::{
    audit::AuditLog,
    config::Tier2ApprovalMode,
    decision::{
        DecisionEvalResult, PrescriptionStatus, ReviewVerdict, Tier2AiReview,
        build_tier2_review_messages, parse_tier2_review_response,
    },
    policy::ActionTier,
    provider::ModelTier,
    scrubber::scrub_outbound,
};

impl AutopilotEngine {
    /// Run Decision AI Tier-2 review on any newly emitted Tier-2 `HumanApprovalCard`s.
    ///
    /// - Never invoked for Tier-0 / Tier-1 rules (0ms / $0 steady-state overhead).
    /// - Respects `ManualOnly`, `Advisory`, and `AutoApprove` (default).
    /// - Safely falls back to `PendingApproval` on air-gapped configs, LLM/JSON errors,
    ///   low confidence, `escalate_to_human`, or tripped `HourlyCircuitBreaker`.
    pub(super) async fn process_tier2_reviews(
        &mut self,
        eval: &mut DecisionEvalResult,
        now_ms: u64,
    ) {
        if eval.blocked_cards.is_empty()
            || self.tier2_approval_mode == Tier2ApprovalMode::ManualOnly
        {
            return;
        }

        let mode = self.tier2_approval_mode;
        let cfg = self.client.config().clone();
        let model = cfg.deep_model.clone();
        let actor = AuditLog::decision_ai_actor(cfg.provider, &model);
        let min_confidence = cfg.tier2_auto_approve_min_confidence;

        for card in &mut eval.blocked_cards {
            let card_id = card.card_id.clone();
            let Some(dossier) = card.dossier.clone() else {
                continue;
            };

            if !self.is_llm_enabled() {
                if mode == Tier2ApprovalMode::AutoApprove {
                    let fallback = make_fallback_review(
                        &model,
                        &actor,
                        &dossier.evidence_hash,
                        now_ms,
                        "Decision AI LLM unconfigured (air-gapped); awaiting human operator approval",
                        "llm_unconfigured",
                    );
                    self.store_card_review(&card_id, fallback.clone());
                    card.ai_review = Some(fallback.clone());
                    eval.prescription.ai_review = Some(fallback);
                    self.audit.append_with_detail(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier2HumanApprovalRequired,
                        card.action_name.as_str(),
                        "fallback_pending_human",
                        format!(
                            "evidence_hash={} reason=llm_unconfigured",
                            dossier.evidence_hash
                        ),
                    );
                }
                continue;
            }

            let messages = build_tier2_review_messages(
                &card.action,
                &eval.prescription.rule_id,
                &eval.prescription.title,
                &dossier,
            );
            let resp = match self
                .client
                .complete_tier(ModelTier::Deep, &messages, true)
                .await
            {
                Ok((resp, _)) => resp,
                Err(err) => {
                    let clean_err = scrub_outbound(&err.to_string()).sanitized;
                    let fallback = make_fallback_review(
                        &model,
                        &actor,
                        &dossier.evidence_hash,
                        now_ms,
                        &format!(
                            "Decision AI review call failed ({clean_err}); awaiting human operator approval"
                        ),
                        "llm_error",
                    );
                    self.store_card_review(&card_id, fallback.clone());
                    card.ai_review = Some(fallback.clone());
                    eval.prescription.ai_review = Some(fallback);
                    self.audit.append_with_detail(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier2HumanApprovalRequired,
                        card.action_name.as_str(),
                        "fallback_pending_human",
                        format!(
                            "evidence_hash={} reason=llm_error error={clean_err}",
                            dossier.evidence_hash
                        ),
                    );
                    continue;
                }
            };

            let raw_content = resp
                .choices
                .into_iter()
                .next()
                .and_then(|c| c.message.content)
                .unwrap_or_default();
            let mut review = match parse_tier2_review_response(
                &raw_content,
                &model,
                &actor,
                &dossier.evidence_hash,
                now_ms,
            ) {
                Ok(parsed) => parsed,
                Err(parse_err) => {
                    let clean_err = scrub_outbound(&parse_err).sanitized;
                    let fallback = make_fallback_review(
                        &model,
                        &actor,
                        &dossier.evidence_hash,
                        now_ms,
                        &format!(
                            "Decision AI review JSON invalid ({clean_err}); awaiting human operator approval"
                        ),
                        "invalid_json",
                    );
                    self.store_card_review(&card_id, fallback.clone());
                    card.ai_review = Some(fallback.clone());
                    eval.prescription.ai_review = Some(fallback);
                    self.audit.append_with_detail(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier2HumanApprovalRequired,
                        card.action_name.as_str(),
                        "fallback_pending_human",
                        format!(
                            "evidence_hash={} reason=invalid_json error={clean_err}",
                            dossier.evidence_hash
                        ),
                    );
                    continue;
                }
            };

            if mode == Tier2ApprovalMode::Advisory {
                self.store_card_review(&card_id, review.clone());
                card.ai_review = Some(review.clone());
                eval.prescription.ai_review = Some(review.clone());
                self.audit.append_with_detail(
                    now_ms,
                    actor.as_str(),
                    ActionTier::Tier2HumanApprovalRequired,
                    card.action_name.as_str(),
                    "advisory_review_attached",
                    format_review_audit_detail(&dossier.evidence_hash, &review, None),
                );
                continue;
            }

            match review.decision {
                ReviewVerdict::Approve if review.confidence_pct >= min_confidence => {
                    let breaker_now_ms = super::unix_now_ms();
                    match self.circuit_breaker.try_acquire(breaker_now_ms) {
                        Ok(_) => {
                            self.store_card_review(&card_id, review.clone());
                            match self
                                .approve_card_with_actor(
                                    &card_id,
                                    &actor,
                                    &review.reasoning,
                                    now_ms,
                                )
                                .await
                            {
                                Ok(exec) => {
                                    *card = exec.card;
                                    eval.prescription.status = PrescriptionStatus::Approved;
                                    eval.prescription.ai_review = Some(review);
                                }
                                Err(err) => {
                                    let clean_err = scrub_outbound(&err.to_string()).sanitized;
                                    review.fallback_reason =
                                        Some(format!("backend_error:{clean_err}"));
                                    self.store_card_review(&card_id, review.clone());
                                    card.ai_review = Some(review.clone());
                                    eval.prescription.ai_review = Some(review.clone());
                                    self.audit.append_with_detail(
                                        now_ms,
                                        actor.as_str(),
                                        ActionTier::Tier2HumanApprovalRequired,
                                        card.action_name.as_str(),
                                        "fallback_pending_human",
                                        format_review_audit_detail(
                                            &dossier.evidence_hash,
                                            &review,
                                            Some("backend_error"),
                                        ),
                                    );
                                }
                            }
                        }
                        Err(breaker) => {
                            let reason = format!(
                                "circuit_breaker_tripped:{}/{}",
                                breaker.count, breaker.limit
                            );
                            review.fallback_reason = Some(reason.clone());
                            self.store_card_review(&card_id, review.clone());
                            card.ai_review = Some(review.clone());
                            eval.prescription.ai_review = Some(review.clone());
                            self.audit.append_with_detail(
                                now_ms,
                                actor.as_str(),
                                ActionTier::Tier2HumanApprovalRequired,
                                card.action_name.as_str(),
                                "circuit_breaker_tripped",
                                format_review_audit_detail(
                                    &dossier.evidence_hash,
                                    &review,
                                    Some(&reason),
                                ),
                            );
                        }
                    }
                }
                ReviewVerdict::Approve => {
                    let reason = format!(
                        "low_confidence:{}<{}",
                        review.confidence_pct, min_confidence
                    );
                    review.fallback_reason = Some(reason.clone());
                    self.store_card_review(&card_id, review.clone());
                    card.ai_review = Some(review.clone());
                    eval.prescription.ai_review = Some(review.clone());
                    self.audit.append_with_detail(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier2HumanApprovalRequired,
                        card.action_name.as_str(),
                        "escalated_low_confidence",
                        format_review_audit_detail(&dossier.evidence_hash, &review, Some(&reason)),
                    );
                }
                ReviewVerdict::EscalateToHuman => {
                    review.fallback_reason = Some("escalate_to_human".to_owned());
                    self.store_card_review(&card_id, review.clone());
                    card.ai_review = Some(review.clone());
                    eval.prescription.ai_review = Some(review.clone());
                    self.audit.append_with_detail(
                        now_ms,
                        actor.as_str(),
                        ActionTier::Tier2HumanApprovalRequired,
                        card.action_name.as_str(),
                        "escalated_to_human",
                        format_review_audit_detail(
                            &dossier.evidence_hash,
                            &review,
                            Some("escalate_to_human"),
                        ),
                    );
                }
                ReviewVerdict::Reject => {
                    self.store_card_review(&card_id, review.clone());
                    if let Ok(rejected_card) =
                        self.reject_card_with_actor(&card_id, &actor, &review.reasoning, now_ms)
                    {
                        *card = rejected_card;
                        eval.prescription.status = PrescriptionStatus::Rejected;
                        eval.prescription.ai_review = Some(review);
                    }
                }
            }
        }
    }

    fn store_card_review(&mut self, card_id: &str, review: Tier2AiReview) {
        if let Some(stored) = self.cards.iter_mut().find(|c| c.card_id == card_id) {
            stored.ai_review = Some(review.clone());
        }
        self.decision.attach_card_review(card_id, review);
    }
}

fn make_fallback_review(
    model: &str,
    actor: &str,
    evidence_hash: &str,
    now_ms: u64,
    reasoning: &str,
    fallback_reason: &str,
) -> Tier2AiReview {
    Tier2AiReview {
        decision: ReviewVerdict::EscalateToHuman,
        confidence_pct: 0,
        reasoning: scrub_outbound(reasoning).sanitized,
        risk_checks: vec![fallback_reason.to_owned()],
        model: model.to_owned(),
        actor: actor.to_owned(),
        evidence_hash: evidence_hash.to_owned(),
        reviewed_at_ms: now_ms,
        fallback_reason: Some(fallback_reason.to_owned()),
    }
}

pub(super) fn format_review_audit_detail(
    evidence_hash: &str,
    review: &Tier2AiReview,
    extra_reason: Option<&str>,
) -> String {
    match extra_reason {
        Some(reason) => format!(
            "evidence_hash={evidence_hash} confidence_pct={} reason={reason} reasoning={}",
            review.confidence_pct, review.reasoning
        ),
        None => format!(
            "evidence_hash={evidence_hash} confidence_pct={} reasoning={}",
            review.confidence_pct, review.reasoning
        ),
    }
}
