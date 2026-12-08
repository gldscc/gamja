#![forbid(unsafe_code)]

use super::{Authorizer, AuthzRequest, AuthzStore, DenialEmitter};
use crate::test_support::mem_tables;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use std::{sync::Arc, time::Duration};

#[test]
fn pass_role_requires_matching_service_context() -> model::Result<()> {
    let access_key = "AKIAEXAMPLEPASSROLE";
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::StaticKey,
        arn: format!("arn:gamja:iam::root:static/{access_key}"),
        namespace: "root".into(),
        userid: access_key.into(),
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: vec![],
        tags: Default::default(),
        transitive_tag_keys: vec![],
        claims: Default::default(),
        auth_method: AuthMethod::StaticKey,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(access_key.into()),
        service_account_id: None,
        peer_node_id: None,
    })?;
    let authorizer = Authorizer::new(
        Arc::new(AuthzStore::new(mem_tables(), Default::default())?),
        Arc::new(contracts::QuarantineSet::new()),
        Arc::new(DenialEmitter::new(Duration::from_secs(60), None)),
        120_000,
        1 << 20,
    );
    let mut request = AuthzRequest::new("iam:PassRole", "arn:gamja:iam::root:role/lambda-exec")
        .with_inline_policy(
            r#"{
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:gamja:iam::root:role/lambda-exec",
                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
            }]
        }"#,
        );
    for (service, allowed) in [
        (Some("lambda.amazonaws.com"), true),
        (Some("ec2.amazonaws.com"), false),
        (None, false),
    ] {
        request.passed_to_service = service;
        assert_eq!(
            authorizer.authorize(&principal, &request)?.is_allow(),
            allowed,
            "{service:?}"
        );
    }
    Ok(())
}
