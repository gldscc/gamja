//! Resource policies and external-claim mappings, not a local users/groups/roles directory.
use crate::identity::Identity;
use contracts::iam_policy::{CompiledIamPolicy, PolicyLimits, PolicyScope};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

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
        {
            return Err(Error::InvalidArgument(
                "invalid external permission mapping",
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
}
pub(crate) fn valid_role(role: &str) -> bool {
    role.len() <= 256
        && role.starts_with("arn:aws:iam::")
        && role.contains(":role/")
        && !role.chars().any(char::is_whitespace)
}

#[derive(Clone, Debug)]
pub struct Policy(CompiledIamPolicy);

impl Policy {
    pub fn parse(json: &str) -> Result<Self> {
        CompiledIamPolicy::from_json(json, PolicyLimits::AUTH, PolicyScope::S3).map(Self)
    }

    pub fn allows(&self, action: &str, resource: &str) -> bool {
        self.0.allows(action, resource)
    }

    /// True only when the policy has no Deny statements and explicitly allows `s3:GetObject`
    /// across every object in `bucket` (never treating `?` wildcards as whole-bucket coverage).
    pub(crate) fn covers_bucket_objects(&self, bucket: &str) -> bool {
        self.0.covers_s3_bucket_objects(bucket)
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
}
