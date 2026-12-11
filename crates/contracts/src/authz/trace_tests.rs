//! Deterministic regression tests for Phase D2 evaluator tracing (`EvalTrace`, `Recorder`,
//! `NoTrace` differential parity, condition tracing, `Redactable`, and the 2,000-entry cap).

use super::*;
use crate::iam_actions::{iam, s3, sts};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

fn role_principal(ns: &str, role: &str, tags: BTreeMap<String, String>) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/sess-1"),
        namespace: ns.into(),
        userid: format!("{role}:sess-1"),
        role_name: Some(role.into()),
        role_session_name: Some("sess-1".into()),
        source_identity: Some("id-42".into()),
        issuer: Some("https://idp.example.com".into()),
        sub: Some("sub-1".into()),
        aud: vec!["gamja".into()],
        tags,
        transitive_tag_keys: vec![],
        claims: BTreeMap::from([
            ("groups".into(), vec!["platform".into()]),
            ("api_token".into(), vec!["super-secret-tok".into()]),
        ]),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some("AKIA123".into()),
        service_account_id: None,
        peer_node_id: None,
    })
    .expect("valid principal")
}

fn doc(id: &str, ns: &str, kind: PolicyKind, json: &str) -> AuthzDoc {
    AuthzDoc {
        doc_id: id.into(),
        authoring_namespace: ns.into(),
        kind,
        policy: Arc::new(compile_policy(json, kind).expect("valid policy")),
    }
}

#[test]
fn failed_string_equals_condition_names_statement_key_expected_and_actual() {
    let policy_arn = Arn::iam_policy("acme", "env-guard").to_gamja_arn();
    let policy_json = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "RequireProdEnv",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::prod-data/*",
                    "Condition": {{
                        "StringEquals": {{
                            "aws:PrincipalTag/env": ["prod", "prod-dr"]
                        }}
                    }}
                }}
            ]
        }}"#,
        s3::GET_OBJECT
    );
    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(&policy_arn, "acme", PolicyKind::Managed, &policy_json)],
        ..Default::default()
    })
    .unwrap();

    let p = role_principal(
        "acme",
        "reader",
        BTreeMap::from([("env".into(), "staging".into())]),
    );
    let ctx = RequestContext::new(
        &p,
        s3::GET_OBJECT,
        "arn:aws:s3:::prod-data/a.txt",
        1_700_000_000,
    );

    let no_trace_decision = evaluate(&set, &ctx, &mut NoTrace);
    let mut rec = Recorder::new();
    let traced_decision = evaluate(&set, &ctx, &mut rec);
    assert_eq!(no_trace_decision, Decision::Deny(DenyReason::IMPLICIT_DENY));
    assert_eq!(traced_decision, no_trace_decision);

    let trace = rec.into_eval_trace(traced_decision);
    assert_eq!(trace.decision, Decision::Deny(DenyReason::IMPLICIT_DENY));
    assert_eq!(trace.deciding_stage, EvalStage::FinalDecision);
    assert!(!trace.truncated);
    assert_eq!(trace.sources.len(), 1);

    let src = &trace.sources[0];
    assert_eq!(src.source, PolicySource::Identity);
    assert_eq!(src.policy_arn, policy_arn);
    assert!(!src.hidden);
    assert_eq!(src.statements.len(), 1);

    let stmt = &src.statements[0];
    assert_eq!(stmt.sid.as_deref(), Some("RequireProdEnv"));
    assert_eq!(stmt.effect, Effect::Allow);
    assert!(stmt.action_match);
    assert!(stmt.resource_match);
    assert_eq!(stmt.principal_match, None);
    assert_eq!(stmt.outcome, StageOutcome::NotMatched);
    assert_eq!(stmt.conditions.len(), 1);

    let cond = &stmt.conditions[0];
    assert_eq!(cond.operator, "StringEquals");
    assert_eq!(cond.key, "aws:PrincipalTag/env");
    assert!(!cond.if_exists);
    assert_eq!(cond.expected, vec!["prod".to_owned(), "prod-dr".to_owned()]);
    assert_eq!(cond.actual, Some(Redactable::Value("staging".to_owned())));
    assert_eq!(cond.result, ConditionOutcome::NotMatched);
}

#[test]
fn explicit_deny_names_denying_statement_and_source_across_all_policy_sources() {
    let p = role_principal("acme", "ops", BTreeMap::new());
    let ctx = RequestContext::new(
        &p,
        s3::DELETE_OBJECT,
        "arn:aws:s3:::vault/file",
        1_700_000_000,
    );

    let allow_all = r#"{"Version":"2012-10-17","Statement":[{"Sid":"AllowAll","Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#;
    let deny_identity = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"DenyDeleteId","Effect":"Deny","Action":"{}","Resource":"arn:aws:s3:::vault/*"}}]}}"#,
        s3::DELETE_OBJECT
    );
    let deny_resource = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"DenyDeleteRes","Effect":"Deny","Principal":"*","Action":"{}","Resource":"arn:aws:s3:::vault/*"}}]}}"#,
        s3::DELETE_OBJECT
    );

    let cases = [
        (
            PolicySource::Identity,
            Arn::iam_policy("acme", "deny-id").to_gamja_arn(),
            "DenyDeleteId",
            EffectiveSetInput {
                identity_docs: vec![
                    doc(
                        "arn:gamja:iam::acme:policy/allow-all",
                        "acme",
                        PolicyKind::Managed,
                        allow_all,
                    ),
                    doc(
                        &Arn::iam_policy("acme", "deny-id").to_gamja_arn(),
                        "acme",
                        PolicyKind::Managed,
                        &deny_identity,
                    ),
                ],
                ..Default::default()
            },
        ),
        (
            PolicySource::Resource,
            Arn::s3_bucket("vault").to_gamja_arn(),
            "DenyDeleteRes",
            EffectiveSetInput {
                identity_docs: vec![doc(
                    "arn:gamja:iam::acme:policy/allow-all",
                    "acme",
                    PolicyKind::Managed,
                    allow_all,
                )],
                resource_policy: Some(doc(
                    &Arn::s3_bucket("vault").to_gamja_arn(),
                    "acme",
                    PolicyKind::Resource,
                    &deny_resource,
                )),
                ..Default::default()
            },
        ),
        (
            PolicySource::PermissionBoundary,
            Arn::iam_policy("acme", "pb-deny").to_gamja_arn(),
            "DenyDeleteId",
            EffectiveSetInput {
                identity_docs: vec![doc(
                    "arn:gamja:iam::acme:policy/allow-all",
                    "acme",
                    PolicyKind::Managed,
                    allow_all,
                )],
                permission_boundary: Some(doc(
                    &Arn::iam_policy("acme", "pb-deny").to_gamja_arn(),
                    "acme",
                    PolicyKind::Boundary,
                    &deny_identity,
                )),
                ..Default::default()
            },
        ),
        (
            PolicySource::SessionPolicy,
            "session:inline".to_owned(),
            "DenyDeleteId",
            EffectiveSetInput {
                identity_docs: vec![doc(
                    "arn:gamja:iam::acme:policy/allow-all",
                    "acme",
                    PolicyKind::Managed,
                    allow_all,
                )],
                session_policy: Some(doc(
                    "session:inline",
                    "acme",
                    PolicyKind::Session,
                    &deny_identity,
                )),
                ..Default::default()
            },
        ),
        (
            PolicySource::Scp,
            Arn::iam_namespace("acme").to_gamja_arn(),
            "DenyDeleteId",
            EffectiveSetInput {
                identity_docs: vec![doc(
                    "arn:gamja:iam::acme:policy/allow-all",
                    "acme",
                    PolicyKind::Managed,
                    allow_all,
                )],
                namespace_boundaries: BTreeMap::from([(
                    "acme".to_owned(),
                    doc(
                        &Arn::iam_namespace("acme").to_gamja_arn(),
                        "acme",
                        PolicyKind::Boundary,
                        &deny_identity,
                    ),
                )]),
                ..Default::default()
            },
        ),
    ];

    for (expected_source, expected_arn, expected_sid, input) in cases {
        let set = EffectiveSet::build(input).unwrap();
        let d_no_trace = evaluate(&set, &ctx, &mut NoTrace);
        let mut rec = Recorder::new();
        let d_rec = evaluate(&set, &ctx, &mut rec);
        assert_eq!(d_no_trace, Decision::Deny(DenyReason::EXPLICIT_DENY));
        assert_eq!(d_rec, d_no_trace);

        let trace = rec.into_eval_trace(d_rec);
        assert_eq!(trace.deciding_stage, EvalStage::ExplicitDeny);
        let denying_src = trace
            .sources
            .iter()
            .find(|s| s.source == expected_source && s.policy_arn == expected_arn)
            .unwrap_or_else(|| panic!("missing denying source {expected_source:?} {expected_arn}"));
        let denying_stmt = denying_src
            .statements
            .iter()
            .find(|st| st.sid.as_deref() == Some(expected_sid))
            .expect("missing denying statement");
        assert_eq!(denying_stmt.effect, Effect::Deny);
        assert!(denying_stmt.action_match);
        assert!(denying_stmt.resource_match);
        assert_eq!(denying_stmt.outcome, StageOutcome::Denied);
    }
}

#[test]
fn implicit_deny_lists_all_evaluated_statements_with_non_matching_parts() {
    let id_arn = Arn::iam_policy("acme", "multi-stmt").to_gamja_arn();
    let res_arn = Arn::s3_bucket("alpha").to_gamja_arn();
    let id_policy = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "WrongAction",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::alpha/*"
                }},
                {{
                    "Sid": "WrongResource",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::beta/*"
                }},
                {{
                    "Sid": "WrongCondition",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::alpha/*",
                    "Condition": {{
                        "Bool": {{ "aws:SecureTransport": "true" }}
                    }}
                }}
            ]
        }}"#,
        s3::PUT_OBJECT,
        s3::GET_OBJECT,
        s3::GET_OBJECT
    );
    let res_policy = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "WrongPrincipal",
                    "Effect": "Allow",
                    "Principal": {{ "Gamja": "other-ns" }},
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::alpha/*"
                }}
            ]
        }}"#,
        s3::GET_OBJECT
    );

    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(&id_arn, "acme", PolicyKind::Managed, &id_policy)],
        resource_policy: Some(doc(&res_arn, "acme", PolicyKind::Resource, &res_policy)),
        ..Default::default()
    })
    .unwrap();
    let p = role_principal("acme", "reader", BTreeMap::new());
    let ctx = RequestContext::new(
        &p,
        s3::GET_OBJECT,
        "arn:aws:s3:::alpha/file.txt",
        1_700_000_000,
    )
    .with_secure_transport(Some(false));

    let d_no_trace = evaluate(&set, &ctx, &mut NoTrace);
    let mut rec = Recorder::new();
    let d_rec = evaluate(&set, &ctx, &mut rec);
    assert_eq!(d_no_trace, Decision::Deny(DenyReason::IMPLICIT_DENY));
    assert_eq!(d_rec, d_no_trace);

    let trace = rec.into_eval_trace(d_rec);
    assert_eq!(trace.deciding_stage, EvalStage::FinalDecision);

    let id_src = trace
        .sources
        .iter()
        .find(|s| s.source == PolicySource::Identity && s.policy_arn == id_arn)
        .expect("identity source recorded");
    assert_eq!(id_src.statements.len(), 3);

    let wrong_action = id_src
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("WrongAction"))
        .unwrap();
    assert!(!wrong_action.action_match);
    assert!(wrong_action.resource_match);
    assert_eq!(wrong_action.outcome, StageOutcome::NotMatched);

    let wrong_res = id_src
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("WrongResource"))
        .unwrap();
    assert!(wrong_res.action_match);
    assert!(!wrong_res.resource_match);
    assert_eq!(wrong_res.outcome, StageOutcome::NotMatched);

    let wrong_cond = id_src
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("WrongCondition"))
        .unwrap();
    assert!(wrong_cond.action_match);
    assert!(wrong_cond.resource_match);
    assert_eq!(wrong_cond.conditions.len(), 1);
    assert_eq!(wrong_cond.conditions[0].key, "aws:SecureTransport");
    assert_eq!(
        wrong_cond.conditions[0].actual,
        Some(Redactable::Value("false".to_owned()))
    );
    assert_eq!(
        wrong_cond.conditions[0].result,
        ConditionOutcome::NotMatched
    );

    let res_src = trace
        .sources
        .iter()
        .find(|s| s.source == PolicySource::Resource && s.policy_arn == res_arn)
        .expect("resource source recorded");
    assert_eq!(res_src.statements.len(), 1);
    assert_eq!(res_src.statements[0].sid.as_deref(), Some("WrongPrincipal"));
    assert_eq!(res_src.statements[0].principal_match, Some(false));
    assert!(res_src.statements[0].action_match);
    assert!(res_src.statements[0].resource_match);
    assert_eq!(res_src.statements[0].outcome, StageOutcome::NotMatched);
}

#[test]
fn redactable_classifies_secure_transport_source_ip_and_external_id() {
    let policy_json = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [{{
                "Sid": "SensitiveChecks",
                "Effect": "Allow",
                "Action": "{}",
                "Resource": "*",
                "Condition": {{
                    "Bool": {{ "aws:SecureTransport": "true" }},
                    "IpAddress": {{ "aws:SourceIp": "10.20.0.0/16" }},
                    "StringEquals": {{ "sts:ExternalId": "expected-ext-id" }}
                }}
            }}]
        }}"#,
        s3::GET_OBJECT
    );
    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            &Arn::iam_policy("acme", "sens").to_gamja_arn(),
            "acme",
            PolicyKind::Managed,
            &policy_json,
        )],
        ..Default::default()
    })
    .unwrap();
    let p = role_principal("acme", "reader", BTreeMap::new());
    let ctx = RequestContext::new(&p, s3::GET_OBJECT, "arn:aws:s3:::b/k", 1_700_000_000)
        .with_secure_transport(Some(true))
        .with_source_ip(Some(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))))
        .with_external_id(Some("actual-secret-ext-id"));

    let mut rec = Recorder::new();
    let d = evaluate(&set, &ctx, &mut rec);
    assert_eq!(d, Decision::Deny(DenyReason::IMPLICIT_DENY));

    let trace = rec.into_eval_trace(d);
    let conds = &trace.sources[0].statements[0].conditions;
    assert_eq!(conds.len(), 3);

    let tls = conds
        .iter()
        .find(|c| c.key == "aws:SecureTransport")
        .unwrap();
    assert_eq!(tls.actual, Some(Redactable::Value("true".to_owned())));
    assert_eq!(tls.result, ConditionOutcome::Matched);

    let ip = conds.iter().find(|c| c.key == "aws:SourceIp").unwrap();
    assert_eq!(
        ip.actual,
        Some(Redactable::SameAccount("10.20.3.4".to_owned()))
    );
    let mut ip_same = ip.actual.clone().unwrap();
    ip_same.redact_for_viewer(true);
    assert_eq!(ip_same, Redactable::Value("10.20.3.4".to_owned()));
    let mut ip_cross = ip.actual.clone().unwrap();
    ip_cross.redact_for_viewer(false);
    assert_eq!(ip_cross, Redactable::Redacted);

    let ext = conds.iter().find(|c| c.key == "sts:ExternalId").unwrap();
    assert_eq!(ext.actual, Some(Redactable::Redacted));
    assert_eq!(ext.result, ConditionOutcome::NotMatched);
    let serialized = serde_json::to_string(&trace).unwrap();
    assert!(!serialized.contains("actual-secret-ext-id"));
}

#[test]
fn recorder_enforces_2000_statement_hard_cap_and_sets_truncated() {
    let make_stmts = |count: usize| {
        let mut docs = Vec::new();
        let mut remaining = count;
        let mut idx = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(100);
            let stmts: Vec<String> = (0..chunk)
                .map(|j| {
                    format!(
                        r#"{{"Sid":"S{idx}_{j}","Effect":"Allow","Action":"{}","Resource":"arn:aws:s3:::other-{idx}-{j}/*"}}"#,
                        s3::GET_OBJECT
                    )
                })
                .collect();
            let json = format!(
                r#"{{"Version":"2012-10-17","Statement":[{}]}}"#,
                stmts.join(",")
            );
            docs.push(doc(
                &Arn::iam_policy("acme", &format!("p-{idx}")).to_gamja_arn(),
                "acme",
                PolicyKind::Managed,
                &json,
            ));
            remaining -= chunk;
            idx += 1;
        }
        docs
    };

    let p = role_principal("acme", "bulk", BTreeMap::new());
    let ctx = RequestContext::new(&p, s3::GET_OBJECT, "arn:aws:s3:::target/k", 1_700_000_000);

    // Exactly 2,000 statements: truncated must be false and all 2,000 retained.
    let set_exact = EffectiveSet::build(EffectiveSetInput {
        identity_docs: make_stmts(MAX_TRACE_ENTRIES),
        ..Default::default()
    })
    .unwrap();
    let mut rec_exact = Recorder::new();
    let d_exact = evaluate(&set_exact, &ctx, &mut rec_exact);
    assert_eq!(d_exact, Decision::Deny(DenyReason::IMPLICIT_DENY));
    let trace_exact = rec_exact.into_eval_trace(d_exact);
    assert!(!trace_exact.truncated);
    assert_eq!(
        trace_exact
            .sources
            .iter()
            .map(|s| s.statements.len())
            .sum::<usize>(),
        MAX_TRACE_ENTRIES
    );

    // 2,001 statements: truncated must be true and capped strictly at 2,000.
    let set_over = EffectiveSet::build(EffectiveSetInput {
        identity_docs: make_stmts(MAX_TRACE_ENTRIES + 1),
        ..Default::default()
    })
    .unwrap();
    let mut rec_over = Recorder::new();
    let d_over = evaluate(&set_over, &ctx, &mut rec_over);
    assert_eq!(d_over, Decision::Deny(DenyReason::IMPLICIT_DENY));
    let trace_over = rec_over.into_eval_trace(d_over);
    assert!(trace_over.truncated);
    assert_eq!(
        trace_over
            .sources
            .iter()
            .map(|s| s.statements.len())
            .sum::<usize>(),
        MAX_TRACE_ENTRIES
    );
}

#[test]
fn recorder_preserves_deciding_explicit_deny_after_2000_non_matching_statements() {
    let mut non_matching_deny_docs = Vec::new();
    for idx in 0..20usize {
        let stmts: Vec<String> = (0..100usize)
            .map(|j| {
                format!(
                    r#"{{"Sid":"NoMatchDeny_{idx}_{j}","Effect":"Deny","Action":"{}","Resource":"arn:aws:s3:::unrelated-{idx}-{j}/*"}}"#,
                    s3::GET_OBJECT
                )
            })
            .collect();
        let json = format!(
            r#"{{"Version":"2012-10-17","Statement":[{}]}}"#,
            stmts.join(",")
        );
        non_matching_deny_docs.push(doc(
            &Arn::iam_policy("acme", &format!("deny-filler-{idx}")).to_gamja_arn(),
            "acme",
            PolicyKind::Managed,
            &json,
        ));
    }

    let deciding_arn = Arn::iam_policy("acme", "late-explicit-deny").to_gamja_arn();
    let deciding_doc = doc(
        &deciding_arn,
        "acme",
        PolicyKind::Managed,
        &format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Sid": "LateExplicitDeny",
                    "Effect": "Deny",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::target/*",
                    "Condition": {{
                        "StringEquals": {{ "aws:PrincipalTag/env": "prod" }}
                    }}
                }}]
            }}"#,
            s3::GET_OBJECT
        ),
    );
    let mut identity_docs = non_matching_deny_docs.clone();
    identity_docs.push(deciding_doc);

    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs,
        ..Default::default()
    })
    .unwrap();
    let p = role_principal(
        "acme",
        "bulk",
        BTreeMap::from([("env".into(), "prod".into())]),
    );
    let ctx = RequestContext::new(
        &p,
        s3::GET_OBJECT,
        "arn:aws:s3:::target/secret",
        1_700_000_000,
    );

    let mut rec = Recorder::new();
    let decision = evaluate(&set, &ctx, &mut rec);
    assert_eq!(decision, Decision::Deny(DenyReason::EXPLICIT_DENY));
    let trace = rec.into_eval_trace(decision);
    assert!(trace.truncated);
    assert_eq!(trace.deciding_stage, EvalStage::ExplicitDeny);
    assert_eq!(
        trace
            .sources
            .iter()
            .map(|s| s.statements.len())
            .sum::<usize>(),
        MAX_TRACE_ENTRIES
    );

    let src = trace
        .sources
        .iter()
        .find(|s| s.source == PolicySource::Identity && s.policy_arn == deciding_arn)
        .expect("deciding explicit-deny source must be preserved within cap");
    let stmt = src
        .statements
        .iter()
        .find(|st| st.sid.as_deref() == Some("LateExplicitDeny"))
        .expect("deciding explicit-deny statement must be preserved within cap");
    assert_eq!(stmt.effect, Effect::Deny);
    assert_eq!(stmt.outcome, StageOutcome::Denied);
    assert!(stmt.action_match && stmt.resource_match);
    assert_eq!(stmt.conditions.len(), 1);
    assert_eq!(stmt.conditions[0].key, "aws:PrincipalTag/env");
    assert_eq!(stmt.conditions[0].result, ConditionOutcome::Matched);

    // Also verify when the deciding explicit deny lives in a later source (resource policy)
    // after 2,000 non-matching identity deny statements.
    let res_arn = "arn:gamja:s3:::target";
    let res_deny_doc = doc(
        res_arn,
        "acme",
        PolicyKind::Resource,
        &format!(
            r#"{{
                "Version": "2012-10-17",
                "Statement": [{{
                    "Sid": "LateResourceDeny",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::target/*"
                }}]
            }}"#,
            s3::GET_OBJECT
        ),
    );
    let set_res = EffectiveSet::build(EffectiveSetInput {
        identity_docs: non_matching_deny_docs,
        resource_policy: Some(res_deny_doc),
        ..Default::default()
    })
    .unwrap();
    let mut rec_res = Recorder::new();
    let d_res = evaluate(&set_res, &ctx, &mut rec_res);
    assert_eq!(d_res, Decision::Deny(DenyReason::EXPLICIT_DENY));
    let trace_res = rec_res.into_eval_trace(d_res);
    assert!(trace_res.truncated);
    assert_eq!(
        trace_res
            .sources
            .iter()
            .map(|s| s.statements.len())
            .sum::<usize>(),
        MAX_TRACE_ENTRIES
    );
    let res_src = trace_res
        .sources
        .iter()
        .find(|s| s.source == PolicySource::Resource && s.policy_arn == res_arn)
        .expect("resource-policy explicit-deny source must be preserved within cap");
    assert!(res_src.statements.iter().any(|st| {
        st.sid.as_deref() == Some("LateResourceDeny")
            && st.effect == Effect::Deny
            && st.outcome == StageOutcome::Denied
    }));
}

#[test]
fn differential_no_trace_matches_recorder_across_full_fixture_corpus() {
    let p_acme = role_principal(
        "acme",
        "worker",
        BTreeMap::from([
            ("env".into(), "prod".into()),
            ("team".into(), "core".into()),
        ]),
    );
    let p_other = role_principal("other", "guest", BTreeMap::new());
    let p_anon = Principal::anonymous();

    let id_allow = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "TagScopedRead",
                    "Effect": "Allow",
                    "Action": ["{}", "{}"],
                    "Resource": "arn:aws:s3:::shared/${{aws:PrincipalTag/team}}/*",
                    "Condition": {{
                        "StringEquals": {{ "aws:PrincipalTag/env": "prod" }},
                        "BoolIfExists": {{ "aws:SecureTransport": "true" }}
                    }}
                }},
                {{
                    "Sid": "PassRoleToS3",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:gamja:iam::acme:role/*",
                    "Condition": {{
                        "StringEquals": {{ "iam:PassedToService": "s3.gamja.internal" }}
                    }}
                }},
                {{
                    "Sid": "ExplicitDenySecret",
                    "Effect": "Deny",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::shared/core/secret/*"
                }}
            ]
        }}"#,
        s3::GET_OBJECT,
        s3::PUT_OBJECT,
        iam::PASS_ROLE
    );
    let pb_doc = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"PbReadOnly","Effect":"Allow","Action":"{}","Resource":"*"}}]}}"#,
        s3::GET_OBJECT
    );
    let sess_doc = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"SessScope","Effect":"Allow","Action":"{}","Resource":"arn:aws:s3:::shared/core/*"}}]}}"#,
        s3::GET_OBJECT
    );
    let scp_doc = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"ScpBucket","Effect":"Allow","Action":["{}","{}"],"Resource":["arn:aws:s3:::shared/*","arn:gamja:iam::acme:role/*"]}}]}}"#,
        s3::GET_OBJECT,
        iam::PASS_ROLE
    );
    let res_doc = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "PublicAnonRead",
                    "Effect": "Allow",
                    "Principal": {{ "Gamja": "anonymous" }},
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::shared/public/*"
                }},
                {{
                    "Sid": "CrossNsRead",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::shared/open/*",
                    "Condition": {{
                        "IpAddress": {{ "aws:SourceIp": "10.0.0.0/8" }}
                    }}
                }}
            ]
        }}"#,
        s3::GET_OBJECT,
        s3::GET_OBJECT
    );

    let fixtures = [
        EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![doc(
                "arn:gamja:iam::acme:policy/main",
                "acme",
                PolicyKind::Managed,
                &id_allow,
            )],
            resource_policy: Some(doc(
                "arn:gamja:s3:::shared",
                "acme",
                PolicyKind::Resource,
                &res_doc,
            )),
            ..Default::default()
        })
        .unwrap(),
        EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![doc(
                "arn:gamja:iam::acme:policy/main",
                "acme",
                PolicyKind::Managed,
                &id_allow,
            )],
            permission_boundary: Some(doc(
                "arn:gamja:iam::acme:policy/pb",
                "acme",
                PolicyKind::Boundary,
                &pb_doc,
            )),
            session_policy: Some(doc(
                "session:inline",
                "acme",
                PolicyKind::Session,
                &sess_doc,
            )),
            namespace_boundaries: BTreeMap::from([(
                "acme".to_owned(),
                doc(
                    "arn:gamja:iam::acme:namespace/acme",
                    "acme",
                    PolicyKind::Boundary,
                    &scp_doc,
                ),
            )]),
            resource_policy: Some(doc(
                "arn:gamja:s3:::shared",
                "acme",
                PolicyKind::Resource,
                &res_doc,
            )),
        })
        .unwrap(),
    ];

    let actions = [
        s3::GET_OBJECT,
        s3::PUT_OBJECT,
        s3::DELETE_OBJECT,
        iam::PASS_ROLE,
    ];
    let resources = [
        "arn:aws:s3:::shared/core/ok.txt",
        "arn:aws:s3:::shared/core/secret/key.txt",
        "arn:aws:s3:::shared/public/readme.md",
        "arn:aws:s3:::shared/open/data.csv",
        "arn:gamja:iam::acme:role/target",
    ];
    let ips = [
        None,
        Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
    ];

    let mut checked = 0usize;
    for (fi, set) in fixtures.iter().enumerate() {
        for principal in [&p_acme, &p_other, &p_anon] {
            for &action in &actions {
                for &resource in &resources {
                    for &tls in &[Some(true), Some(false), None] {
                        for &ip in &ips {
                            let ctx =
                                RequestContext::new(principal, action, resource, 1_750_000_000)
                                    .with_secure_transport(tls)
                                    .with_source_ip(ip)
                                    .with_passed_to_service(Some("s3.gamja.internal"));
                            let d_fast = evaluate(set, &ctx, &mut NoTrace);
                            let mut rec = Recorder::new();
                            let d_rec = evaluate(set, &ctx, &mut rec);
                            assert_eq!(
                                d_fast, d_rec,
                                "fixture={fi} action={action} resource={resource} tls={tls:?} ip={ip:?}"
                            );
                            let trace = rec.into_eval_trace(d_rec);
                            assert_eq!(trace.decision, d_fast);
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked >= 500);

    // Trust policy differential parity as well.
    let trust = compile_policy(
        &format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"TrustAllow","Effect":"Allow","Principal":{{"Gamja":"acme"}},"Action":"{}"}}]}}"#,
            sts::ASSUME_ROLE
        ),
        PolicyKind::RoleTrust,
    )
    .unwrap();
    for principal in [&p_acme, &p_other, &p_anon] {
        let ctx = RequestContext::new(principal, sts::ASSUME_ROLE, "*", 1_750_000_000);
        let d_fast = evaluate_trust_policy(
            &trust,
            "arn:gamja:iam::acme:role/target",
            &ctx,
            &mut NoTrace,
        );
        let mut rec = Recorder::new();
        let d_rec =
            evaluate_trust_policy(&trust, "arn:gamja:iam::acme:role/target", &ctx, &mut rec);
        assert_eq!(d_fast, d_rec);
        assert_eq!(rec.into_eval_trace(d_rec).decision, d_fast);
    }

    // Run the full existing evaluator corpus (unresolved vars, traversal, action/service aliases,
    // boundaries, trust policies, peer policies, elasticache/kvstore) through both NoTrace and
    // Recorder and assert each path preserves the expected decision.
    super::tests::run_existing_evaluator_corpus_both_tracers();

    // Explicit expected-decision checks for unresolved-variable conditions (Allow fails closed,
    // Deny matches fail-closed) and action aliases under both NoTrace and Recorder.
    let assert_both = |set: &EffectiveSet, ctx: &RequestContext<'_>, expected: Decision| {
        let d_fast = evaluate(set, ctx, &mut NoTrace);
        let mut rec = Recorder::new();
        let d_rec = evaluate(set, ctx, &mut rec);
        assert_eq!(d_fast, expected, "NoTrace mismatch for {}", ctx.action);
        assert_eq!(d_rec, expected, "Recorder mismatch for {}", ctx.action);
        assert_eq!(rec.into_eval_trace(d_rec).decision, expected);
    };

    let unresolved_cond_allow = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "arn:gamja:iam::acme:policy/unresolved-cond-allow",
            "acme",
            PolicyKind::Managed,
            &format!(
                r#"{{
                    "Version": "2012-10-17",
                    "Statement": [{{
                        "Sid": "CondVarAllow",
                        "Effect": "Allow",
                        "Action": "{}",
                        "Resource": "arn:aws:s3:::shared/*",
                        "Condition": {{
                            "StringEquals": {{ "aws:PrincipalTag/env": "${{aws:PrincipalTag/missing}}" }}
                        }}
                    }}]
                }}"#,
                s3::GET_OBJECT
            ),
        )],
        ..Default::default()
    })
    .unwrap();
    let unresolved_cond_deny = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "arn:gamja:iam::acme:policy/unresolved-cond-deny",
            "acme",
            PolicyKind::Managed,
            &format!(
                r#"{{
                    "Version": "2012-10-17",
                    "Statement": [
                        {{
                            "Sid": "BroadAllow",
                            "Effect": "Allow",
                            "Action": "{}",
                            "Resource": "arn:aws:s3:::shared/*"
                        }},
                        {{
                            "Sid": "CondVarDeny",
                            "Effect": "Deny",
                            "Action": "{}",
                            "Resource": "arn:aws:s3:::shared/*",
                            "Condition": {{
                                "StringEquals": {{ "aws:PrincipalTag/env": "${{aws:PrincipalTag/missing}}" }}
                            }}
                        }}
                    ]
                }}"#,
                s3::GET_OBJECT,
                s3::GET_OBJECT
            ),
        )],
        ..Default::default()
    })
    .unwrap();
    let s3_ctx = RequestContext::new(
        &p_acme,
        s3::GET_OBJECT,
        "arn:aws:s3:::shared/item",
        1_750_000_000,
    );
    assert_both(
        &unresolved_cond_allow,
        &s3_ctx,
        Decision::Deny(DenyReason::IMPLICIT_DENY),
    );
    assert_both(
        &unresolved_cond_deny,
        &s3_ctx,
        Decision::Deny(DenyReason::EXPLICIT_DENY),
    );

    let alias_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "arn:gamja:iam::acme:policy/alias-eval",
            "acme",
            PolicyKind::Managed,
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowEcrPull",
                        "Effect": "Allow",
                        "Action": "registry:Pull",
                        "Resource": "arn:aws:ecr:us-east-1:acme:repository/app"
                    },
                    {
                        "Sid": "AllowKvstoreConnect",
                        "Effect": "Allow",
                        "Action": ["elasticache:Connect", "elasticache:Describe*"],
                        "Resource": "arn:aws:elasticache:us-east-1:acme:cluster:prod"
                    },
                    {
                        "Sid": "DenyKvstoreDelete",
                        "Effect": "Deny",
                        "Action": "kvstore:DeleteCluster",
                        "Resource": "arn:gamja:kvstore:us-east-1:acme:cluster:prod"
                    }
                ]
            }"#,
        )],
        ..Default::default()
    })
    .unwrap();
    assert_both(
        &alias_set,
        &RequestContext::new(
            &p_acme,
            "registry:Pull",
            "arn:gamja:registry:us-east-1:acme:repository/app",
            1_750_000_000,
        ),
        Decision::Allow,
    );
    assert_both(
        &alias_set,
        &RequestContext::new(
            &p_acme,
            "kvstore:Connect",
            "arn:gamja:kvstore:us-east-1:acme:cluster:prod",
            1_750_000_000,
        ),
        Decision::Allow,
    );
    assert_both(
        &alias_set,
        &RequestContext::new(
            &p_acme,
            "kvstore:DescribeClusters",
            "arn:gamja:kvstore:us-east-1:acme:cluster:prod",
            1_750_000_000,
        ),
        Decision::Allow,
    );
    assert_both(
        &alias_set,
        &RequestContext::new(
            &p_acme,
            "elasticache:DeleteCluster",
            "arn:aws:elasticache:us-east-1:acme:cluster:prod",
            1_750_000_000,
        ),
        Decision::Deny(DenyReason::EXPLICIT_DENY),
    );
}

#[test]
fn deny_reason_wire_serde_preserves_compact_string_and_detailed_trace_forms() {
    let compact = Decision::Deny(DenyReason::IMPLICIT_DENY);
    let compact_json = serde_json::to_value(&compact).unwrap();
    assert_eq!(compact_json, serde_json::json!({ "deny": "implicit_deny" }));
    let roundtrip_compact: Decision = serde_json::from_value(compact_json).unwrap();
    assert_eq!(roundtrip_compact, compact);

    let trace = EvalTrace {
        decision: Decision::Deny(DenyReason::IMPLICIT_DENY),
        deciding_stage: EvalStage::IdentityAllow,
        sources: vec![PolicySourceTrace {
            source: PolicySource::Identity,
            policy_arn: "arn:gamja:iam::acme:policy/hidden-pol".into(),
            hidden: true,
            statements: Vec::new(),
        }],
        truncated: false,
    };
    let detailed = Decision::Deny(DenyReason::IMPLICIT_DENY.with_trace(trace.clone()));
    let detailed_json = serde_json::to_value(&detailed).unwrap();
    assert_eq!(detailed_json["deny"]["kind"], "implicit_deny");
    assert_eq!(detailed_json["deny"]["trace"]["sources"][0]["hidden"], true);
    assert!(
        detailed_json["deny"]["trace"]["sources"][0]
            .get("statements")
            .is_none()
    );
    let roundtrip_detailed: Decision = serde_json::from_value(detailed_json).unwrap();
    assert_eq!(roundtrip_detailed, detailed);
    assert_eq!(roundtrip_detailed.trace(), Some(&trace));
}

#[derive(Default)]
struct CountingBoundaryTracer<const ENABLED_FLAG: bool> {
    blocked_boundaries: BTreeMap<String, usize>,
    scp_source_opens: BTreeMap<String, usize>,
    authoring_boundary_stmt_evals: usize,
}

impl<const ENABLED_FLAG: bool> Tracer for CountingBoundaryTracer<ENABLED_FLAG> {
    const ENABLED: bool = ENABLED_FLAG;

    fn on_source(&mut self, source: PolicySource, policy_arn: &str) {
        if source == PolicySource::Scp {
            *self
                .scp_source_opens
                .entry(policy_arn.to_owned())
                .or_default() += 1;
        }
    }

    fn on_condition(&mut self, _trace: ConditionTrace) {}

    fn record_statement(&mut self, event: StatementTraceEvent<'_>) {
        if event.stage == EvalStage::AuthoringBoundary {
            self.authoring_boundary_stmt_evals += 1;
        }
    }

    fn record_stage(&mut self, stage: EvalStage, outcome: StageOutcome, detail: &str) {
        if stage == EvalStage::AuthoringBoundary && outcome == StageOutcome::Blocked {
            *self
                .blocked_boundaries
                .entry(detail.to_owned())
                .or_default() += 1;
        }
    }
}

#[test]
fn shared_authoring_boundary_evaluates_once_per_call_for_both_tracers() {
    let allow_data_json = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [{{
                "Sid": "AllowDataRead",
                "Effect": "Allow",
                "Action": "{}",
                "Resource": "arn:aws:s3:::data-bucket/*"
            }}]
        }}"#,
        s3::GET_OBJECT
    );
    let restricted_boundary_json = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [
                {{
                    "Sid": "AllowSandboxOnly",
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::sandbox-bucket/*"
                }},
                {{
                    "Sid": "AllowArchiveOnly",
                    "Effect": "Allow",
                    "Action": "{}",
                    "Resource": "arn:aws:s3:::archive-bucket/*"
                }}
            ]
        }}"#,
        s3::GET_OBJECT
    );

    let restricted_boundary_arn = Arn::iam_namespace("restricted").to_gamja_arn();
    let acme_boundary_arn = Arn::iam_namespace("acme").to_gamja_arn();

    // 1. Multiple candidate allows sharing a blocking boundary, followed by an allowing policy
    //    in another namespace (plus a trailing duplicate in `acme` to verify early short-circuit
    //    under `!T::ENABLED` and single SCP evaluation under `T::ENABLED`).
    let mut identity_docs = (0..8)
        .map(|i| {
            doc(
                &Arn::iam_policy("restricted", &format!("allow-{i}")).to_gamja_arn(),
                "restricted",
                PolicyKind::Managed,
                &allow_data_json,
            )
        })
        .collect::<Vec<_>>();
    identity_docs.push(doc(
        &Arn::iam_policy("acme", "allow-primary").to_gamja_arn(),
        "acme",
        PolicyKind::Managed,
        &allow_data_json,
    ));
    identity_docs.push(doc(
        &Arn::iam_policy("acme", "allow-secondary").to_gamja_arn(),
        "acme",
        PolicyKind::Managed,
        &allow_data_json,
    ));

    let shared_then_allow = EffectiveSet::build(EffectiveSetInput {
        identity_docs,
        namespace_boundaries: BTreeMap::from([
            (
                "restricted".into(),
                doc(
                    &restricted_boundary_arn,
                    "restricted",
                    PolicyKind::Boundary,
                    &restricted_boundary_json,
                ),
            ),
            (
                "acme".into(),
                doc(
                    &acme_boundary_arn,
                    "acme",
                    PolicyKind::Boundary,
                    &allow_data_json,
                ),
            ),
        ]),
        ..Default::default()
    })
    .unwrap();

    let principal = role_principal("acme", "reader", BTreeMap::new());
    let req = RequestContext::new(
        &principal,
        s3::GET_OBJECT,
        "arn:aws:s3:::data-bucket/item.parquet",
        1_750_000_000,
    );

    assert_eq!(
        evaluate(&shared_then_allow, &req, &mut NoTrace),
        Decision::Allow
    );
    let mut rec = Recorder::new();
    assert_eq!(
        evaluate(&shared_then_allow, &req, &mut rec),
        Decision::Allow
    );

    let mut fast_counter = CountingBoundaryTracer::<false>::default();
    assert_eq!(
        evaluate(&shared_then_allow, &req, &mut fast_counter),
        Decision::Allow
    );
    assert_eq!(fast_counter.blocked_boundaries.get("restricted"), Some(&1));
    assert_eq!(fast_counter.blocked_boundaries.len(), 1);

    let mut traced_counter = CountingBoundaryTracer::<true>::default();
    assert_eq!(
        evaluate(&shared_then_allow, &req, &mut traced_counter),
        Decision::Allow
    );
    assert_eq!(
        traced_counter.blocked_boundaries.get("restricted"),
        Some(&1)
    );
    assert_eq!(
        traced_counter
            .scp_source_opens
            .get(&restricted_boundary_arn),
        Some(&1)
    );
    assert_eq!(
        traced_counter.scp_source_opens.get(&acme_boundary_arn),
        Some(&1)
    );
    // 2 statements in restricted boundary + 1 statement in acme boundary.
    assert_eq!(traced_counter.authoring_boundary_stmt_evals, 3);

    // 2. Shared blocking boundary across identity docs and resource policy still evaluates once.
    let all_blocked = EffectiveSet::build(EffectiveSetInput {
        identity_docs: (0..3)
            .map(|i| {
                doc(
                    &Arn::iam_policy("restricted", &format!("allow-{i}")).to_gamja_arn(),
                    "restricted",
                    PolicyKind::Managed,
                    &allow_data_json,
                )
            })
            .collect(),
        resource_policy: Some(doc(
            &Arn::s3_bucket("data-bucket").to_gamja_arn(),
            "restricted",
            PolicyKind::Resource,
            &format!(
                r#"{{
                    "Version": "2012-10-17",
                    "Statement": [{{
                        "Sid": "BucketAllow",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "{}",
                        "Resource": "arn:aws:s3:::data-bucket/*"
                    }}]
                }}"#,
                s3::GET_OBJECT
            ),
        )),
        namespace_boundaries: BTreeMap::from([(
            "restricted".into(),
            doc(
                &restricted_boundary_arn,
                "restricted",
                PolicyKind::Boundary,
                &restricted_boundary_json,
            ),
        )]),
        ..Default::default()
    })
    .unwrap();

    let mut fast_blocked = CountingBoundaryTracer::<false>::default();
    assert_eq!(
        evaluate(&all_blocked, &req, &mut fast_blocked),
        Decision::Deny(DenyReason::AUTHORING_BOUNDARY)
    );
    assert_eq!(fast_blocked.blocked_boundaries.get("restricted"), Some(&1));

    let mut traced_blocked = CountingBoundaryTracer::<true>::default();
    assert_eq!(
        evaluate(&all_blocked, &req, &mut traced_blocked),
        Decision::Deny(DenyReason::AUTHORING_BOUNDARY)
    );
    assert_eq!(
        traced_blocked.blocked_boundaries.get("restricted"),
        Some(&1)
    );
    assert_eq!(
        traced_blocked
            .scp_source_opens
            .get(&restricted_boundary_arn),
        Some(&1)
    );

    // 3. Spill past the inline memo capacity (10 distinct blocking namespaces, 2 policies each)
    //    followed by an allowing policy: every distinct boundary evaluates once.
    let mut spill_docs = Vec::new();
    let mut spill_boundaries = BTreeMap::new();
    for ns_idx in 0..10 {
        let ns = format!("ns-{ns_idx}");
        spill_boundaries.insert(
            ns.clone(),
            doc(
                &Arn::iam_namespace(&ns).to_gamja_arn(),
                &ns,
                PolicyKind::Boundary,
                &restricted_boundary_json,
            ),
        );
        for pol_idx in 0..2 {
            spill_docs.push(doc(
                &Arn::iam_policy(&ns, &format!("p-{pol_idx}")).to_gamja_arn(),
                &ns,
                PolicyKind::Managed,
                &allow_data_json,
            ));
        }
    }
    spill_docs.push(doc(
        &Arn::iam_policy("acme", "allow-final").to_gamja_arn(),
        "acme",
        PolicyKind::Managed,
        &allow_data_json,
    ));
    spill_boundaries.insert(
        "acme".into(),
        doc(
            &acme_boundary_arn,
            "acme",
            PolicyKind::Boundary,
            &allow_data_json,
        ),
    );
    let spill_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: spill_docs,
        namespace_boundaries: spill_boundaries,
        ..Default::default()
    })
    .unwrap();

    let mut fast_spill = CountingBoundaryTracer::<false>::default();
    assert_eq!(evaluate(&spill_set, &req, &mut fast_spill), Decision::Allow);
    assert_eq!(fast_spill.blocked_boundaries.len(), 10);
    assert!(fast_spill.blocked_boundaries.values().all(|&c| c == 1));

    let mut traced_spill = CountingBoundaryTracer::<true>::default();
    assert_eq!(
        evaluate(&spill_set, &req, &mut traced_spill),
        Decision::Allow
    );
    assert_eq!(traced_spill.blocked_boundaries.len(), 10);
    assert!(traced_spill.blocked_boundaries.values().all(|&c| c == 1));
    assert_eq!(traced_spill.scp_source_opens.len(), 11);
    assert!(traced_spill.scp_source_opens.values().all(|&c| c == 1));

    // 4. Explicit deny precedence remains intact with shared boundaries present.
    let explicit_deny_json = format!(
        r#"{{
            "Version": "2012-10-17",
            "Statement": [{{
                "Sid": "ExplicitDenyData",
                "Effect": "Deny",
                "Action": "{}",
                "Resource": "arn:aws:s3:::data-bucket/*"
            }}]
        }}"#,
        s3::GET_OBJECT
    );
    let deny_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![
            doc(
                &Arn::iam_policy("restricted", "allow-0").to_gamja_arn(),
                "restricted",
                PolicyKind::Managed,
                &allow_data_json,
            ),
            doc(
                &Arn::iam_policy("acme", "allow-1").to_gamja_arn(),
                "acme",
                PolicyKind::Managed,
                &allow_data_json,
            ),
            doc(
                &Arn::iam_policy("acme", "deny-2").to_gamja_arn(),
                "acme",
                PolicyKind::Managed,
                &explicit_deny_json,
            ),
        ],
        namespace_boundaries: BTreeMap::from([(
            "restricted".into(),
            doc(
                &restricted_boundary_arn,
                "restricted",
                PolicyKind::Boundary,
                &restricted_boundary_json,
            ),
        )]),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        evaluate(&deny_set, &req, &mut NoTrace),
        Decision::Deny(DenyReason::EXPLICIT_DENY)
    );
    let mut deny_rec = Recorder::new();
    assert_eq!(
        evaluate(&deny_set, &req, &mut deny_rec),
        Decision::Deny(DenyReason::EXPLICIT_DENY)
    );
}
