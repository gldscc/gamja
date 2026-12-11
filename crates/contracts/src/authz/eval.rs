//! Generic monomorphized IAM evaluator (`evaluate<T: Tracer>`, `evaluate_trust_policy`, `needs`).

use super::{
    condition::ContextNeeds,
    condition_eval::{ConditionOutcome, evaluate_condition},
    context::{Decision, DenyReason, EffectiveSet, IndexedDoc, RequestContext},
    policy::{CompiledPolicy, CompiledStatement, Effect},
    trace::{EvalStage, StageOutcome, StatementTraceEvent, Tracer},
    vars::{MAX_EXPANSIONS_PER_STMT, ResolveOutcome, match_arn_tokens},
};
use std::borrow::Cow;

/// Phase-1 pre-flight check reporting lazy-loaded resource context keys needed for `action`.
pub fn needs(effective: &EffectiveSet, action: &str) -> ContextNeeds {
    let action_lower = crate::iam_actions::normalize_action_service(action).to_ascii_lowercase();
    let mut out = ContextNeeds::default();
    let mut visit_doc = |indexed: &IndexedDoc| {
        for stmt_idx in indexed.index.candidates(&action_lower) {
            let stmt = &indexed.doc.policy.statements[stmt_idx];
            if action_matches(stmt, &action_lower) {
                for cond in &stmt.conditions {
                    out.record_key(&cond.key);
                }
            }
        }
    };
    for d in &effective.identity_docs {
        visit_doc(d);
    }
    for d in effective.namespace_boundaries.values() {
        visit_doc(d);
    }
    if let Some(ref d) = effective.permission_boundary {
        visit_doc(d);
    }
    if let Some(ref d) = effective.session_policy {
        visit_doc(d);
    }
    if let Some(ref d) = effective.resource_policy {
        visit_doc(d);
    }
    out
}

/// Evaluate an [`EffectiveSet`] for `req` using the canonical IAM evaluation order:
/// ExplicitDeny -> Identity/Resource Allows filtered by authoring namespace boundary ->
/// ImplicitDeny -> PermissionBoundary -> SessionPolicy -> Allow.
pub fn evaluate<T: Tracer>(
    effective: &EffectiveSet,
    req: &RequestContext<'_>,
    tracer: &mut T,
) -> Decision {
    let action_lower =
        crate::iam_actions::normalize_action_service(req.action).to_ascii_lowercase();

    // 1. Explicit Deny across every document in the effective set.
    let all_docs = effective
        .identity_docs
        .iter()
        .chain(effective.namespace_boundaries.values())
        .chain(effective.permission_boundary.iter())
        .chain(effective.session_policy.iter())
        .chain(effective.resource_policy.iter());

    for indexed in all_docs {
        if find_matching_statement(
            indexed,
            &action_lower,
            req,
            Effect::Deny,
            EvalStage::ExplicitDeny,
            tracer,
        )
        .is_some()
        {
            tracer.record_stage(
                EvalStage::FinalDecision,
                StageOutcome::Denied,
                "explicit deny matched",
            );
            return Decision::Deny(DenyReason::ExplicitDeny);
        }
    }

    // 2. Candidate Allows from identity docs (filtered by authoring namespace boundary)
    //    and same-account resource policy (matching Principal).
    let mut has_allow = false;
    let mut blocked_by_authoring_boundary = false;

    for indexed in &effective.identity_docs {
        if find_matching_statement(
            indexed,
            &action_lower,
            req,
            Effect::Allow,
            EvalStage::IdentityAllow,
            tracer,
        )
        .is_some()
        {
            if let Some(boundary) = effective
                .namespace_boundaries
                .get(&indexed.doc.authoring_namespace)
            {
                if find_matching_statement(
                    boundary,
                    &action_lower,
                    req,
                    Effect::Allow,
                    EvalStage::AuthoringBoundary,
                    tracer,
                )
                .is_some()
                {
                    has_allow = true;
                } else {
                    blocked_by_authoring_boundary = true;
                    tracer.record_stage(
                        EvalStage::AuthoringBoundary,
                        StageOutcome::Blocked,
                        &indexed.doc.authoring_namespace,
                    );
                }
            } else {
                has_allow = true;
            }
        }
    }

    if let Some(ref res_doc) = effective.resource_policy
        && find_matching_statement(
            res_doc,
            &action_lower,
            req,
            Effect::Allow,
            EvalStage::ResourcePolicy,
            tracer,
        )
        .is_some()
    {
        if let Some(boundary) = effective
            .namespace_boundaries
            .get(&res_doc.doc.authoring_namespace)
        {
            if find_matching_statement(
                boundary,
                &action_lower,
                req,
                Effect::Allow,
                EvalStage::AuthoringBoundary,
                tracer,
            )
            .is_some()
            {
                has_allow = true;
            } else {
                blocked_by_authoring_boundary = true;
            }
        } else {
            has_allow = true;
        }
    }

    if !has_allow {
        let reason = if blocked_by_authoring_boundary {
            DenyReason::AuthoringBoundary
        } else {
            DenyReason::ImplicitDeny
        };
        tracer.record_stage(
            EvalStage::FinalDecision,
            StageOutcome::Denied,
            "no matching allow after authoring boundary",
        );
        return Decision::Deny(reason);
    }

    // 3. Principal Permission Boundary (if attached).
    if let Some(ref pb) = effective.permission_boundary
        && find_matching_statement(
            pb,
            &action_lower,
            req,
            Effect::Allow,
            EvalStage::PermissionBoundary,
            tracer,
        )
        .is_none()
    {
        tracer.record_stage(
            EvalStage::FinalDecision,
            StageOutcome::Denied,
            "blocked by permission boundary",
        );
        return Decision::Deny(DenyReason::PermissionBoundary);
    }

    // 4. Session Policy narrowing (STS / ServiceAccount, if attached).
    if let Some(ref sp) = effective.session_policy
        && find_matching_statement(
            sp,
            &action_lower,
            req,
            Effect::Allow,
            EvalStage::SessionPolicy,
            tracer,
        )
        .is_none()
    {
        tracer.record_stage(
            EvalStage::FinalDecision,
            StageOutcome::Denied,
            "blocked by session policy",
        );
        return Decision::Deny(DenyReason::SessionPolicy);
    }

    tracer.record_stage(EvalStage::FinalDecision, StageOutcome::Allowed, "allowed");
    Decision::Allow
}

/// Evaluate a Role Trust Policy (`sts:AssumeRole`, `sts:AssumeRoleWithWebIdentity`, `sts:TagSession`).
pub fn evaluate_trust_policy<T: Tracer>(
    trust_policy: &CompiledPolicy,
    doc_id: &str,
    req: &RequestContext<'_>,
    tracer: &mut T,
) -> Decision {
    let action_lower =
        crate::iam_actions::normalize_action_service(req.action).to_ascii_lowercase();
    for stmt in &trust_policy.statements {
        if stmt.effect == Effect::Deny && statement_matches(stmt, &action_lower, req) {
            tracer.record_statement(StatementTraceEvent {
                stage: EvalStage::TrustPolicy,
                doc_id,
                policy_kind: trust_policy.kind,
                sid: stmt.sid.as_deref(),
                effect: Effect::Deny,
                outcome: StageOutcome::Matched,
                detail: "trust policy explicit deny",
            });
            tracer.record_stage(
                EvalStage::FinalDecision,
                StageOutcome::Denied,
                "trust policy explicit deny",
            );
            return Decision::Deny(DenyReason::ExplicitDeny);
        }
    }
    for stmt in &trust_policy.statements {
        if stmt.effect == Effect::Allow && statement_matches(stmt, &action_lower, req) {
            tracer.record_statement(StatementTraceEvent {
                stage: EvalStage::TrustPolicy,
                doc_id,
                policy_kind: trust_policy.kind,
                sid: stmt.sid.as_deref(),
                effect: Effect::Allow,
                outcome: StageOutcome::Matched,
                detail: "trust policy allow",
            });
            tracer.record_stage(EvalStage::FinalDecision, StageOutcome::Allowed, "allowed");
            return Decision::Allow;
        }
    }
    tracer.record_stage(
        EvalStage::FinalDecision,
        StageOutcome::Denied,
        "trust policy implicit deny",
    );
    Decision::Deny(DenyReason::ImplicitDeny)
}

fn find_matching_statement<'a, T: Tracer>(
    indexed: &'a IndexedDoc,
    action_lower: &str,
    req: &RequestContext<'_>,
    effect: Effect,
    stage: EvalStage,
    tracer: &mut T,
) -> Option<Option<&'a str>> {
    for stmt_idx in indexed.index.candidates(action_lower) {
        let stmt = &indexed.doc.policy.statements[stmt_idx];
        if stmt.effect != effect {
            continue;
        }
        if statement_matches(stmt, action_lower, req) {
            tracer.record_statement(StatementTraceEvent {
                stage,
                doc_id: &indexed.doc.doc_id,
                policy_kind: indexed.doc.kind,
                sid: stmt.sid.as_deref(),
                effect,
                outcome: StageOutcome::Matched,
                detail: "statement matched",
            });
            return Some(stmt.sid.as_deref());
        }
    }
    None
}

fn action_matches(stmt: &CompiledStatement, action_lower: &str) -> bool {
    let matched = stmt.actions.iter().any(|a| a.matches(action_lower));
    if stmt.negated_actions {
        !matched
    } else {
        matched
    }
}

fn statement_matches(
    stmt: &CompiledStatement,
    action_lower: &str,
    req: &RequestContext<'_>,
) -> bool {
    if !action_matches(stmt, action_lower) {
        return false;
    }
    if let Some(ref pm) = stmt.principal {
        let p_ok = pm.matches(req.principal, stmt.effect);
        let effective_p_ok = if stmt.negated_principal { !p_ok } else { p_ok };
        if !effective_p_ok {
            return false;
        }
    }
    if !resource_matches(stmt, req) {
        return false;
    }
    conditions_match(stmt, req)
}

fn resource_matches(stmt: &CompiledStatement, req: &RequestContext<'_>) -> bool {
    let mut matched_any = false;
    let mut saw_unresolved = false;
    for tpl in &stmt.resources {
        match tpl.resolve(req.principal, req.target_role_name, MAX_EXPANSIONS_PER_STMT) {
            ResolveOutcome::Unresolved => {
                saw_unresolved = true;
            }
            ResolveOutcome::Resolved(variants) => {
                if variants
                    .iter()
                    .any(|toks| match_arn_tokens(toks, req.resource, true))
                {
                    matched_any = true;
                }
            }
        }
    }
    if stmt.effect == Effect::Deny {
        if saw_unresolved {
            return true;
        }
        return if stmt.negated_resources {
            !matched_any
        } else {
            matched_any
        };
    }
    if stmt.negated_resources {
        if saw_unresolved {
            return false;
        }
        !matched_any
    } else {
        matched_any
    }
}

fn conditions_match(stmt: &CompiledStatement, req: &RequestContext<'_>) -> bool {
    for cond in &stmt.conditions {
        let owned_vals = req.resolve_condition_key(&cond.key);
        let refs: Vec<&str> = owned_vals.iter().map(Cow::as_ref).collect();
        match evaluate_condition(cond, &refs, req.principal, req.target_role_name) {
            ConditionOutcome::Matched => {}
            ConditionOutcome::NotMatched => return false,
            ConditionOutcome::UnresolvedVar => {
                if stmt.effect == Effect::Allow {
                    return false;
                }
            }
        }
    }
    true
}
