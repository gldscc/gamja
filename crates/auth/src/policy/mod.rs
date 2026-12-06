//! Resource policies and external-claim mappings, not a local users/groups/roles directory.
use crate::identity::Identity;
use contracts::iam_policy::{CompiledIamPolicy, PolicyLimits, PolicyScope};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub role_arn: String,
    pub issuer: String,
    #[serde(default)]
    pub subjects_any: Vec<String>,
    #[serde(default)]
    pub groups_any: Vec<String>,
    #[serde(default)]
    pub roles_any: Vec<String>,
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub console_admin: bool,
    pub enabled: bool,
    pub policy_json: String,
    #[serde(default)]
    pub trusted_principals: Vec<String>,
    #[serde(default)]
    pub external_id: Option<String>,
}
impl Mapping {
    pub fn validate(&self) -> Result<()> {
        self.validated_policy().map(drop)
    }
    pub(crate) fn validated_policy(&self) -> Result<Policy> {
        if !valid_role(&self.role_arn)
            || self.issuer.is_empty()
            || self.issuer.len() > 2048
            || self.subjects_any.len() > 64
            || self
                .subjects_any
                .iter()
                .any(|v| v.is_empty() || v.len() > 256)
            || !crate::identity::valid_claims(&self.groups_any)
            || !crate::identity::valid_claims(&self.roles_any)
            || self.trusted_principals.len() > 64
            || self
                .trusted_principals
                .iter()
                .any(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            || self
                .external_id
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 1224 || v.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "invalid external permission mapping".into(),
            ));
        }
        Policy::parse(&self.policy_json)
    }
    pub fn matches(&self, identity: &Identity) -> bool {
        self.enabled
            && self.issuer == identity.issuer
            && (self.allow_any_authenticated
                || self.subjects_any.contains(&identity.subject)
                || identity.groups.iter().any(|g| self.groups_any.contains(g))
                || identity.roles.iter().any(|r| self.roles_any.contains(r)))
    }

    /// Returns `true` when `trusted_principals` is empty (delegating trust to caller IAM/RBAC)
    /// or matches at least one non-empty caller identifier via `*` wildcard matching.
    pub fn trusts_principal(&self, candidates: &[&str]) -> bool {
        if self.trusted_principals.is_empty() {
            return true;
        }
        self.trusted_principals.iter().any(|pattern| {
            candidates
                .iter()
                .copied()
                .filter(|candidate| !candidate.is_empty())
                .any(|candidate| model::pattern::glob_star_match(pattern, candidate))
        })
    }

    /// Constant-time `ExternalId` verification when `self.external_id` is configured.
    pub fn verify_external_id(&self, supplied: Option<&str>) -> bool {
        match (&self.external_id, supplied) {
            (None, _) => true,
            (Some(expected), Some(actual)) => ct_eq(expected, actual),
            (Some(_), None) => false,
        }
    }
}

/// Constant-time string comparison helper for STS trust secrets such as `ExternalId`.
pub fn ct_eq(a: &str, b: &str) -> bool {
    model::crypto::ct_str_eq(a, b)
}

pub(crate) fn valid_role(role: &str) -> bool {
    role.len() <= 256
        && (role.starts_with("arn:aws:iam::") || role.starts_with("arn:gamja:iam::"))
        && role.contains(":role/")
        && !role.chars().any(char::is_whitespace)
}

#[derive(Clone, Debug)]
pub struct Policy(Arc<CompiledIamPolicy>);

impl Policy {
    /// Parse a mapping policy supporting multi-service IAM actions and resources.
    pub fn parse(json: &str) -> Result<Self> {
        CompiledIamPolicy::from_json(json, PolicyLimits::AUTH, PolicyScope::MultiService)
            .map(Arc::new)
            .map(Self)
    }

    /// Parse an inline STS session policy bounded by `PolicyLimits::SESSION` (2048 B).
    pub fn parse_session_policy(json: &str) -> Result<Self> {
        CompiledIamPolicy::from_json(json, PolicyLimits::SESSION, PolicyScope::MultiService)
            .map(Arc::new)
            .map(Self)
    }

    pub fn allows(&self, action: &str, resource: &str) -> bool {
        self.0.allows(action, resource)
    }

    /// True only when the policy has no Deny statements and explicitly allows `s3:GetObject`
    /// across every object in `bucket` (never treating `?` wildcards as whole-bucket coverage).
    pub(crate) fn covers_bucket_objects(&self, bucket: &str) -> bool {
        self.0.covers_s3_bucket_objects(bucket)
    }

    #[cfg(test)]
    pub(crate) fn shares_compiled(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_bucket_objects_rejects_question_mark_and_deny() {
        let one_char = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::shared"},
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/?"}
            ]}"#,
        )
        .unwrap();
        assert!(!one_char.covers_bucket_objects("shared"));

        let whole = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"}
            ]}"#,
        )
        .unwrap();
        assert!(whole.covers_bucket_objects("shared"));
        assert!(!whole.covers_bucket_objects("other"));

        let star = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}
            ]}"#,
        )
        .unwrap();
        assert!(star.covers_bucket_objects("shared"));

        let with_deny = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},
                {"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/secret/*"}
            ]}"#,
        )
        .unwrap();
        assert!(!with_deny.covers_bucket_objects("shared"));
    }

    #[test]
    fn multi_service_session_policy_and_mapping_trust_helpers() {
        use contracts::iam_actions::{dynamodb, gamjavector, sts};

        let mapping_policy = Policy::parse(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":["s3:GetObject","dynamodb:PutItem","gamjavector:QueryVectors","sts:AssumeRole"],"Resource":"*"}
            ]}"#,
        )
        .unwrap();
        assert!(mapping_policy.allows(
            dynamodb::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders"
        ));
        assert!(mapping_policy.allows(
            gamjavector::QUERY_VECTORS,
            "arn:aws:gamjavector:us-east-1:0:index/docs"
        ));
        assert!(mapping_policy.allows(sts::ASSUME_ROLE, "arn:aws:iam::123456789012:role/next"));

        let session = Policy::parse_session_policy(
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:*:*:table/orders"}
            ]}"#,
        )
        .unwrap();
        assert!(session.allows(
            dynamodb::GET_ITEM,
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders"
        ));
        assert!(!session.allows(
            dynamodb::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders"
        ));

        let oversized = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/{}"}}]}}"#,
            "a".repeat(2048)
        );
        assert!(Policy::parse_session_policy(&oversized).is_err());

        let mut mapping = Mapping {
            role_arn: "arn:aws:iam::123456789012:role/reader".into(),
            issuer: "https://idp.example.test".into(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json:
                r#"{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#
                    .into(),
            trusted_principals: Vec::new(),
            external_id: None,
        };
        assert!(mapping.trusts_principal(&["oidc:any"]));
        assert!(mapping.verify_external_id(None));

        mapping.trusted_principals = vec!["arn:aws:iam::123456789012:role/source-*".into()];
        mapping.external_id = Some("tenant-secret-42".into());
        mapping.validate().unwrap();
        assert!(mapping.trusts_principal(&["arn:aws:iam::123456789012:role/source-a"]));
        assert!(!mapping.trusts_principal(&["arn:aws:iam::123456789012:role/other"]));
        assert!(mapping.verify_external_id(Some("tenant-secret-42")));
        assert!(!mapping.verify_external_id(Some("tenant-secret-43")));
        assert!(!mapping.verify_external_id(None));
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
    }
}
