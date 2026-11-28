//! Conversational Tier-2 confirmation/rejection parsing, 60s window, and `AskResponse` DTOs.

use crate::service::{AutopilotService, map_autopilot_err};
use autopilot::{
    ApprovalCardStatus, DecisionPrescription, HumanApprovalCard, PolicyDecision, PolicyGate,
    ScrubReport, Tier2Action, unix_now_ms,
};
use model::{Error, Result};
use serde::Serialize;

pub(crate) const CONVERSATIONAL_CONFIRM_WINDOW_MS: u64 = 60_000;

/// Parsed conversational operator confirmation or rejection directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConversationalDirective {
    Confirm { target_id: String },
    Reject { target_id: String, reason: String },
}

/// Canonical JSON response returned by `POST /v1/autopilot/ask`.
#[derive(Clone, Debug, Serialize)]
pub struct AskResponse {
    pub configured: bool,
    pub native_decision_enabled: bool,
    pub llm_enabled: bool,
    pub mode: &'static str,
    pub answer: String,
    pub model_used: Option<String>,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub rejected_forbidden_tools: Vec<String>,
    pub scrub_report: ScrubReport,
    pub suggested_prompts: Vec<String>,
    pub prescriptions_referenced: Vec<String>,
    pub audit_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<HumanApprovalCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_result: Option<serde_json::Value>,
}

pub(crate) fn parse_conversational_directive(question: &str) -> Option<ConversationalDirective> {
    let mut parts = question.split_whitespace();
    let verb = parts.next()?;
    let target = parts.next()?.trim();
    if target.is_empty() || target.len() > 128 {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    if verb.eq_ignore_ascii_case("confirm") || verb == "승인" {
        if rest.is_empty() {
            return Some(ConversationalDirective::Confirm {
                target_id: target.to_owned(),
            });
        }
        return None;
    }
    if verb.eq_ignore_ascii_case("reject") || verb == "거절" {
        let reason = if rest.is_empty() {
            "rejected via conversational pilot".to_owned()
        } else {
            rest.join(" ")
        };
        return Some(ConversationalDirective::Reject {
            target_id: target.to_owned(),
            reason,
        });
    }
    None
}

pub(crate) fn find_matching_pending_card<'a>(
    cards: &'a [HumanApprovalCard],
    target_id: &str,
) -> Option<&'a HumanApprovalCard> {
    if let Some(exact) = cards
        .iter()
        .rev()
        .find(|c| c.status == ApprovalCardStatus::Pending && c.card_id == target_id)
    {
        return Some(exact);
    }
    cards.iter().rev().find(|c| {
        c.status == ApprovalCardStatus::Pending && tier2_target_matches(&c.action, target_id)
    })
}

pub(crate) fn tier2_target_matches(action: &Tier2Action, target_id: &str) -> bool {
    match action {
        Tier2Action::DecommissionNode { node_id, .. } => node_id == target_id,
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            ..
        } => group_id == target_id || target_replica_id == target_id,
        Tier2Action::DeleteBucketOrVolume { target, .. } => target == target_id,
        Tier2Action::ChangeErasurePolicy { target, .. } => target == target_id,
        Tier2Action::DrainRack { rack_id, .. } => rack_id == target_id,
        Tier2Action::UpgradeCommit { target_version, .. } => target_version == target_id,
        Tier2Action::RestoreWormSnapshot {
            lock_id,
            target_scope,
            ..
        } => lock_id == target_id || target_scope == target_id,
        Tier2Action::UnrecognizedAction { raw_name, .. } => raw_name == target_id,
    }
}

pub(crate) fn verify_tier2_policy_gate(action: &Tier2Action) -> std::result::Result<(), String> {
    let (name, args) = match action {
        Tier2Action::DecommissionNode { node_id, reason } => (
            "decommission_node",
            serde_json::json!({ "node_id": node_id, "reason": reason }),
        ),
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => (
            "force_failover",
            serde_json::json!({
                "group_id": group_id,
                "target_replica_id": target_replica_id,
                "reason": reason,
            }),
        ),
        Tier2Action::DeleteBucketOrVolume { target, reason } => (
            "delete_bucket_or_volume",
            serde_json::json!({ "target": target, "reason": reason }),
        ),
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => (
            "change_erasure_policy",
            serde_json::json!({ "target": target, "policy": policy, "reason": reason }),
        ),
        Tier2Action::DrainRack { rack_id, reason } => (
            "drain_rack",
            serde_json::json!({ "rack_id": rack_id, "reason": reason }),
        ),
        Tier2Action::UpgradeCommit {
            target_version,
            reason,
        } => (
            "upgrade_commit",
            serde_json::json!({ "target_version": target_version, "reason": reason }),
        ),
        Tier2Action::RestoreWormSnapshot {
            lock_id,
            target_scope,
            target_generation,
            reason,
        } => (
            "restore_worm_snapshot",
            serde_json::json!({
                "lock_id": lock_id,
                "target_scope": target_scope,
                "target_generation": target_generation,
                "reason": reason,
            }),
        ),
        Tier2Action::UnrecognizedAction { raw_name, raw_args } => {
            (raw_name.as_str(), raw_args.clone())
        }
    };
    match PolicyGate::evaluate(name, &args, false) {
        PolicyDecision::RequiresHumanApproval { .. } => Ok(()),
        PolicyDecision::ForbiddenDataRead { reason, .. } => Err(reason),
        other => Err(format!("unexpected PolicyGate decision: {other:?}")),
    }
}

pub(crate) fn build_suggested_prompts(
    pending_cards: &[&HumanApprovalCard],
    prescriptions: &[DecisionPrescription],
    llm_enabled: bool,
) -> Vec<String> {
    let mut prompts = Vec::new();
    for card in pending_cards.iter().take(2) {
        prompts.push(format!("confirm {}", card.card_id));
        prompts.push(format!("reject {}", card.card_id));
    }
    for rx in prescriptions.iter().rev().take(2) {
        prompts.push(format!("Explain {}", rx.prescription_id));
    }
    if prompts.is_empty() {
        if llm_enabled {
            prompts.push("Check cluster health and quorum status".to_owned());
            prompts.push("Summarize recent maintenance and scrub activity".to_owned());
        } else {
            prompts.push("Check pending Tier 2 approval cards".to_owned());
            prompts.push("Verify cluster telemetry and scrub status".to_owned());
        }
    }
    prompts
}

pub(crate) fn collect_referenced_prescriptions(
    prescriptions: &[DecisionPrescription],
    question: &str,
    answer: &str,
) -> Vec<String> {
    let mut ids = Vec::new();
    for rx in prescriptions.iter().rev() {
        if (question.contains(&rx.prescription_id) || answer.contains(&rx.prescription_id))
            && !ids.contains(&rx.prescription_id)
        {
            ids.push(rx.prescription_id.clone());
        }
    }
    for rx in prescriptions.iter().rev().take(8) {
        if !ids.contains(&rx.prescription_id) {
            ids.push(rx.prescription_id.clone());
        }
    }
    ids
}

fn card_prescriptions(prescriptions: &[DecisionPrescription], card_id: &str) -> Vec<String> {
    prescriptions
        .iter()
        .rev()
        .filter(|rx| rx.approval_card_id.as_deref() == Some(card_id))
        .map(|rx| rx.prescription_id.clone())
        .collect()
}

pub(crate) async fn execute_conversational_directive(
    service: &AutopilotService,
    directive: ConversationalDirective,
    actor: Option<&str>,
) -> Result<serde_json::Value> {
    let mut engine = service.engine_lock().await;
    service.record_ask_metric();
    let llm_enabled = engine.is_llm_enabled();
    let mode = if llm_enabled {
        "assisted"
    } else {
        "native_only"
    };
    let actor_name = actor
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or("autopilot-operator");
    let now_ms = unix_now_ms();

    let target_id = match &directive {
        ConversationalDirective::Confirm { target_id }
        | ConversationalDirective::Reject { target_id, .. } => target_id.clone(),
    };
    let matched = find_matching_pending_card(engine.approval_cards(), &target_id).cloned();
    let Some(card) = matched else {
        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
        let resp = AskResponse {
            configured: true,
            native_decision_enabled: true,
            llm_enabled,
            mode,
            answer: format!("No pending Tier 2 approval card matched '{target_id}'."),
            model_used: None,
            escalated_to_deep: false,
            steps_taken: 0,
            step_cap_reached: false,
            blocked_cards: Vec::new(),
            rejected_forbidden_tools: Vec::new(),
            scrub_report: Default::default(),
            suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
            prescriptions_referenced: collect_referenced_prescriptions(rx_list, &target_id, ""),
            audit_seq: None,
            decision_status: Some("not_found"),
            card: None,
            execution_result: None,
        };
        return serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)));
    };

    if let ConversationalDirective::Confirm { .. } = &directive {
        if !service.is_card_window_valid(&card, now_ms) {
            let expired_card = engine
                .reject_card(
                    &card.card_id,
                    actor_name,
                    "60s confirmation window expired",
                    now_ms,
                )
                .map_err(map_autopilot_err)?;
            service.sync_after_card_decision(&engine);
            let audit_seq = engine.audit_log().entries().last().map(|e| e.seq);
            let pending = engine.pending_cards();
            let rx_list = engine.prescriptions();
            let resp = AskResponse {
                configured: true,
                native_decision_enabled: true,
                llm_enabled,
                mode,
                answer: format!(
                    "Confirmation window (60s) expired for '{}' ({}). Card closed and audited (#{}).",
                    card.card_id,
                    card.action_name,
                    audit_seq.unwrap_or(0)
                ),
                model_used: None,
                escalated_to_deep: false,
                steps_taken: 0,
                step_cap_reached: false,
                blocked_cards: Vec::new(),
                rejected_forbidden_tools: Vec::new(),
                scrub_report: Default::default(),
                suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
                prescriptions_referenced: card_prescriptions(rx_list, &card.card_id),
                audit_seq,
                decision_status: Some("expired"),
                card: Some(expired_card),
                execution_result: None,
            };
            return serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)));
        }
        if let Err(reason) = verify_tier2_policy_gate(&card.action) {
            return Err(Error::Conflict(reason));
        }
        service.set_backend_human_actor(actor_name);
        let exec = engine
            .approve_card(&card.card_id, actor_name, now_ms)
            .await
            .map_err(map_autopilot_err)?;
        service.sync_backend_decision_ai_actor(&engine);
        service.sync_after_card_decision(&engine);
        let local_seq = engine.audit_log().entries().last().map(|e| e.seq);
        let ctrl_seq = exec
            .execution_result
            .get("audit_seq")
            .and_then(|v| v.as_u64());
        let audit_seq = ctrl_seq.or(local_seq);
        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
        let resp = AskResponse {
            configured: true,
            native_decision_enabled: true,
            llm_enabled,
            mode,
            answer: format!(
                "Approved and executed Tier 2 action '{}' for '{}' (audit #{}).",
                exec.card.action_name,
                exec.card.card_id,
                audit_seq.unwrap_or(0)
            ),
            model_used: None,
            escalated_to_deep: false,
            steps_taken: 0,
            step_cap_reached: false,
            blocked_cards: Vec::new(),
            rejected_forbidden_tools: Vec::new(),
            scrub_report: Default::default(),
            suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
            prescriptions_referenced: card_prescriptions(rx_list, &exec.card.card_id),
            audit_seq,
            decision_status: Some("approved"),
            card: Some(exec.card),
            execution_result: Some(exec.execution_result),
        };
        return serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)));
    }

    let reason = match directive {
        ConversationalDirective::Reject { reason, .. } => reason,
        ConversationalDirective::Confirm { .. } => String::new(),
    };
    let rejected = engine
        .reject_card(&card.card_id, actor_name, &reason, now_ms)
        .map_err(map_autopilot_err)?;
    service.sync_after_card_decision(&engine);
    let audit_seq = engine.audit_log().entries().last().map(|e| e.seq);
    let pending = engine.pending_cards();
    let rx_list = engine.prescriptions();
    let resp = AskResponse {
        configured: true,
        native_decision_enabled: true,
        llm_enabled,
        mode,
        answer: format!(
            "Rejected Tier 2 action '{}' for '{}' (audit #{}).",
            rejected.action_name,
            rejected.card_id,
            audit_seq.unwrap_or(0)
        ),
        model_used: None,
        escalated_to_deep: false,
        steps_taken: 0,
        step_cap_reached: false,
        blocked_cards: Vec::new(),
        rejected_forbidden_tools: Vec::new(),
        scrub_report: Default::default(),
        suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
        prescriptions_referenced: card_prescriptions(rx_list, &rejected.card_id),
        audit_seq,
        decision_status: Some("rejected"),
        card: Some(rejected),
        execution_result: None,
    };
    serde_json::to_value(resp).map_err(|e| Error::Backend(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_en_and_ko_directives() {
        assert_eq!(
            parse_conversational_directive("confirm card-000001"),
            Some(ConversationalDirective::Confirm {
                target_id: "card-000001".into()
            })
        );
        assert_eq!(
            parse_conversational_directive("승인 node-01"),
            Some(ConversationalDirective::Confirm {
                target_id: "node-01".into()
            })
        );
        assert_eq!(
            parse_conversational_directive("거절 card-000002 오탐 확인"),
            Some(ConversationalDirective::Reject {
                target_id: "card-000002".into(),
                reason: "오탐 확인".into()
            })
        );
        assert_eq!(parse_conversational_directive("Why is node-01 slow?"), None);
    }
}
