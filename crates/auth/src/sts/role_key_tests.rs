//! Regression: STS sessions are keyed by the canonical `arn:gamja:iam::{ns}:role/{name}` role ARN,
//! so a role update/deletion invalidates sessions issued from every partition/account spelling.

use super::{AssumeRoleRequest, build_assumed_role_arn, canonical_session_role_arn};
use crate::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    test_support::{loopback_cfg, mem_tables},
};

const CANONICAL_ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
const ROLE_SPELLINGS: [&str; 4] = [
    "arn:aws:iam::000000000000:role/lambda-exec",
    "arn:aws:iam::root:role/lambda-exec",
    "arn:gamja:iam::000000000000:role/lambda-exec",
    "arn:gamja:iam::root:role/lambda-exec",
];

fn seed_lambda_role(auth: &Authority) {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace("root").unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "lambda-exec".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::allowed-bucket/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
}

#[test]
fn canonical_session_role_arn_normalizes_every_partition_and_account_spelling() {
    for spelling in ROLE_SPELLINGS {
        assert_eq!(
            canonical_session_role_arn(spelling).unwrap(),
            CANONICAL_ROLE,
            "{spelling}"
        );
    }
    assert_eq!(
        canonical_session_role_arn("arn:aws:iam::tenant-a:role/reader").unwrap(),
        "arn:gamja:iam::tenant-a:role/reader"
    );
    for invalid in [
        "",
        "not-a-role",
        "arn:gamja:s3:::bucket",
        "arn:aws:iam::root:user/alice",
        "arn:other:iam::root:role/x",
    ] {
        assert!(canonical_session_role_arn(invalid).is_err(), "{invalid}");
    }
    assert_eq!(
        build_assumed_role_arn("arn:aws:iam::000000000000:role/lambda-exec", "s1"),
        "arn:gamja:sts::root:assumed-role/lambda-exec/s1"
    );
}

#[tokio::test]
async fn role_invalidation_evicts_sessions_issued_from_all_four_role_arn_spellings() {
    let auth = Authority::new(mem_tables(), loopback_cfg()).await.unwrap();
    seed_lambda_role(&auth);

    let mut access_keys = Vec::with_capacity(ROLE_SPELLINGS.len());
    for spelling in ROLE_SPELLINGS {
        let assumed = auth
            .assume_role_as_service(
                "lambda.amazonaws.com",
                AssumeRoleRequest {
                    role_arn: spelling,
                    role_session_name: "inv-1",
                    duration_seconds: Some(900),
                    ..AssumeRoleRequest::default()
                },
            )
            .await
            .unwrap();
        // The AWS STS wire response still echoes the caller's requested partition.
        let partition = &spelling[..spelling.find(":iam::").unwrap()];
        assert!(
            assumed
                .assumed_role_arn
                .starts_with(&format!("{partition}:sts::")),
            "{spelling} -> {}",
            assumed.assumed_role_arn
        );
        let access = assumed.credentials.access_key_id;
        let session = auth
            .signing_session(&access)
            .await
            .unwrap()
            .expect("issued session must resolve");
        assert_eq!(session.role_arn(), CANONICAL_ROLE, "{spelling}");
        assert!(
            session
                .allows("s3:GetObject", "arn:gamja:s3:::allowed-bucket/a.txt")
                .unwrap(),
            "{spelling}"
        );
        assert!(
            auth.sts_cache.get(&access).is_some(),
            "{spelling} session must be cached before invalidation"
        );
        access_keys.push(access);
    }

    // Role update/deletion invalidates by the single canonical `RoleRecord::arn()` key.
    let record = auth
        .authz_store()
        .get_role("root", "lambda-exec")
        .unwrap()
        .unwrap();
    assert_eq!(record.arn(), CANONICAL_ROLE);
    auth.sts_cache.invalidate_role(&record.arn());

    for (spelling, access) in ROLE_SPELLINGS.iter().zip(&access_keys) {
        assert!(
            auth.sts_cache.get(access).is_none(),
            "{spelling} session survived canonical role invalidation"
        );
    }
}
