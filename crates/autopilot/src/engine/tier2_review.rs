//! Decision AI Tier-2 OpenRouter JSON review, circuit-breaker gating, and safe fallbacks.

use super::AutopilotEngine;
use crate::{
    audit::AuditLog,
    config::Tier2ApprovalMode,
    decision::{
        DecisionEvalResult, DecisionPrescription, PrescriptionStatus, ReviewVerdict, Tier2AiReview,
        Tier2EvidenceDossier, build_tier2_review_messages, parse_tier2_review_response,
    },
    policy::{ActionTier, HumanApprovalCard},
    provider::ModelTier,
    scrubber::scrub_outbound,
};

struct ReviewContext {
    mode: Tier2ApprovalMode,
    model: String,
    actor: String,
    min_confidence: u8,
    now_ms: u64,
}

struct ReviewFetchError {
    reasoning: String,
    fallback_reason: &'static str,
    audit_detail: String,
}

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

        let cfg = self.client.config().clone();
        let ctx = ReviewContext {
            mode: self.tier2_approval_mode,
            model: cfg.deep_model.clone(),
            actor: AuditLog::decision_ai_actor(cfg.provider, &cfg.deep_model),
            min_confidence: cfg.tier2_auto_approve_min_confidence,
            now_ms,
        };
        let rule_id = eval.prescription.rule_id.clone();
        let title = eval.prescription.title.clone();

        for card in &mut eval.blocked_cards {
            self.review_single_card(card, &mut eval.prescription, &rule_id, &title, &ctx)
                .await;
        }
    }

    async fn review_single_card(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        rule_id: &str,
        title: &str,
        ctx: &ReviewContext,
    ) {
        let Some(dossier) = card.dossier.clone() else {
            return;
        };

        if !self.is_llm_enabled() {
            if ctx.mode == Tier2ApprovalMode::AutoApprove {
                let fallback = make_fallback_review(
                    &ctx.model,
                    &ctx.actor,
                    &dossier.evidence_hash,
                    ctx.now_ms,
                    "Decision AI LLM unconfigured (air-gapped); awaiting human operator approval",
                    "llm_unconfigured",
                );
                let detail = format!(
                    "evidence_hash={} reason=llm_unconfigured",
                    dossier.evidence_hash
                );
                self.attach_review_and_audit(
                    card,
                    prescription,
                    fallback,
                    ctx,
                    "fallback_pending_human",
                    detail,
                );
            }
            return;
        }

        let review = match self
            .fetch_and_parse_review(card, rule_id, title, &dossier, ctx)
            .await
        {
            Ok(parsed) => parsed,
            Err(err) => {
                let fallback = make_fallback_review(
                    &ctx.model,
                    &ctx.actor,
                    &dossier.evidence_hash,
                    ctx.now_ms,
                    &err.reasoning,
                    err.fallback_reason,
                );
                self.attach_review_and_audit(
                    card,
                    prescription,
                    fallback,
                    ctx,
                    "fallback_pending_human",
                    err.audit_detail,
                );
                return;
            }
        };

        if ctx.mode == Tier2ApprovalMode::Advisory {
            let detail = format_review_audit_detail(&dossier.evidence_hash, &review, None);
            self.attach_review_and_audit(
                card,
                prescription,
                review,
                ctx,
                "advisory_review_attached",
                detail,
            );
            return;
        }

        self.apply_review_verdict(card, prescription, review, &dossier.evidence_hash, ctx)
            .await;
    }

    async fn fetch_and_parse_review(
        &self,
        card: &HumanApprovalCard,
        rule_id: &str,
        title: &str,
        dossier: &Tier2EvidenceDossier,
        ctx: &ReviewContext,
    ) -> Result<Tier2AiReview, ReviewFetchError> {
        let messages = build_tier2_review_messages(&card.action, rule_id, title, dossier);
        let resp = self
            .client
            .complete_tier(ModelTier::Deep, &messages, true)
            .await
            .map_err(|err| {
                let clean_err = scrub_outbound(&err.to_string()).sanitized;
                ReviewFetchError {
                    reasoning: format!(
                        "Decision AI review call failed ({clean_err}); awaiting human operator approval"
                    ),
                    fallback_reason: "llm_error",
                    audit_detail: format!(
                        "evidence_hash={} reason=llm_error error={clean_err}",
                        dossier.evidence_hash
                    ),
                }
            })?
            .0;

        let raw_content = resp
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .unwrap_or_default();

        parse_tier2_review_response(
            &raw_content,
            &ctx.model,
            &ctx.actor,
            &dossier.evidence_hash,
            ctx.now_ms,
        )
        .map_err(|parse_err| {
            let clean_err = scrub_outbound(&parse_err).sanitized;
            ReviewFetchError {
                reasoning: format!(
                    "Decision AI review JSON invalid ({clean_err}); awaiting human operator approval"
                ),
                fallback_reason: "invalid_json",
                audit_detail: format!(
                    "evidence_hash={} reason=invalid_json error={clean_err}",
                    dossier.evidence_hash
                ),
            }
        })
    }

    async fn apply_review_verdict(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        mut review: Tier2AiReview,
        evidence_hash: &str,
        ctx: &ReviewContext,
    ) {
        match review.decision {
            ReviewVerdict::Approve if review.confidence_pct >= ctx.min_confidence => {
                self.try_auto_approve_card(card, prescription, review, evidence_hash, ctx)
                    .await;
            }
            ReviewVerdict::Approve => {
                let reason = format!(
                    "low_confidence:{}<{}",
                    review.confidence_pct, ctx.min_confidence
                );
                review.fallback_reason = Some(reason.clone());
                let detail = format_review_audit_detail(evidence_hash, &review, Some(&reason));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "escalated_low_confidence",
                    detail,
                );
            }
            ReviewVerdict::EscalateToHuman => {
                review.fallback_reason = Some("escalate_to_human".to_owned());
                let detail =
                    format_review_audit_detail(evidence_hash, &review, Some("escalate_to_human"));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "escalated_to_human",
                    detail,
                );
            }
            ReviewVerdict::Reject => {
                let card_id = card.card_id.clone();
                self.store_card_review(&card_id, review.clone());
                if let Ok(rejected_card) =
                    self.reject_card_with_actor(&card_id, &ctx.actor, &review.reasoning, ctx.now_ms)
                {
                    *card = rejected_card;
                    prescription.status = PrescriptionStatus::Rejected;
                    prescription.ai_review = Some(review);
                }
            }
        }
    }

    async fn try_auto_approve_card(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        mut review: Tier2AiReview,
        evidence_hash: &str,
        ctx: &ReviewContext,
    ) {
        let card_id = card.card_id.clone();
        let breaker_now_ms = super::unix_now_ms();
        match self.circuit_breaker.try_acquire(breaker_now_ms) {
            Ok(_) => {
                self.store_card_review(&card_id, review.clone());
                match self
                    .approve_card_with_actor(&card_id, &ctx.actor, &review.reasoning, ctx.now_ms)
                    .await
                {
                    Ok(exec) => {
                        *card = exec.card;
                        prescription.status = PrescriptionStatus::Approved;
                        prescription.ai_review = Some(review);
                    }
                    Err(err) => {
                        let clean_err = scrub_outbound(&err.to_string()).sanitized;
                        review.fallback_reason = Some(format!("backend_error:{clean_err}"));
                        let detail = format_review_audit_detail(
                            evidence_hash,
                            &review,
                            Some("backend_error"),
                        );
                        self.attach_review_and_audit(
                            card,
                            prescription,
                            review,
                            ctx,
                            "fallback_pending_human",
                            detail,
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
                let detail = format_review_audit_detail(evidence_hash, &review, Some(&reason));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "circuit_breaker_tripped",
                    detail,
                );
            }
        }
    }

    fn attach_review_and_audit(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        review: Tier2AiReview,
        ctx: &ReviewContext,
        audit_outcome: &str,
        audit_detail: String,
    ) {
        self.store_card_review(&card.card_id, review.clone());
        card.ai_review = Some(review.clone());
        prescription.ai_review = Some(review);
        self.audit.append_with_detail(
            ctx.now_ms,
            ctx.actor.as_str(),
            ActionTier::Tier2HumanApprovalRequired,
            card.action_name.as_str(),
            audit_outcome,
            audit_detail,
        );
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
