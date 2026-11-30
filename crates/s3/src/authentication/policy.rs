use contracts::iam_policy::{CompiledIamPolicy, PolicyLimits, PolicyScope};

/// Supported identity-policy subset. Conditions, principals and negated fields are rejected.
#[derive(Clone, Debug)]
pub struct Policy(CompiledIamPolicy);

impl Policy {
    pub fn from_json(json: &str) -> model::Result<Self> {
        CompiledIamPolicy::from_json(json, PolicyLimits::S3, PolicyScope::S3).map(Self)
    }

    pub(crate) fn allows(&self, action: &str, resource: &str) -> bool {
        self.0.allows(action, resource)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::iam_policy::GlobMatcher;

    #[test]
    fn deny_wins_and_unsupported_constructs_are_rejected() {
        let policy = Policy::from_json(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::bucket/*"},{"Effect":"Deny","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::bucket/private/*"}]}"#).unwrap();
        assert!(policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::bucket/private/file"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::other/file"));
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{}}}"#
            )
            .is_err()
        );
        assert!(
            Policy::from_json(
                r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*"}}"#
            )
            .is_err()
        );
        assert!(GlobMatcher::compile("a/*/?.txt").matches::<false>("a/long/path/감.txt"));
    }

    #[test]
    fn policy_evaluation_semantics_precedence_and_bounds() {
        // Explicit Deny overrides Allow regardless of statement order.
        let deny_first = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "DenyPrivate", "Effect": "Deny", "Action": ["s3:Get*"], "Resource": "arn:aws:s3:::b/priv/*"},
                    {"Sid": "AllowAll", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}
                ]
            }"#,
        )
        .unwrap();
        assert!(deny_first.allows("S3:GetObject", "arn:aws:s3:::b/pub/k"));
        assert!(!deny_first.allows("S3:GetObject", "arn:aws:s3:::b/priv/k"));
        assert!(deny_first.allows("s3:PutObject", "arn:aws:s3:::b/priv/k"));

        // Default deny when no statement matches.
        assert!(!deny_first.allows("iam:PassRole", "arn:aws:s3:::b/pub/k"));

        // Literal escape characters and UTF-8 `?` matching.
        let escape_policy = Policy::from_json(
            r#"{
                "Statement": {
                    "Effect": "Allow",
                    "Action": ["s3:?etObject", "s3:List*"],
                    "Resource": [
                        "arn:aws:s3:::b/dir\\file",
                        "arn:aws:s3:::b/[literal]/?/end",
                        "arn:aws:s3:::b/multi/*/?.bin"
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(escape_policy.allows("s3:GetObject", r"arn:aws:s3:::b/dir\file"));
        assert!(!escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/dirfile"));
        assert!(escape_policy.allows("s3:listbucket", "arn:aws:s3:::b/[literal]/감/end"));
        assert!(!escape_policy.allows("s3:ListBucket", "arn:aws:s3:::b/[literal]/ab/end"));
        assert!(escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/multi/x/y/힣.bin"));
        assert!(!escape_policy.allows("s3:GetObject", "arn:aws:s3:::b/multi/x/y/ab.bin"));

        // Bounds checks remain intact.
        let too_many_statements = format!(
            r#"{{"Statement":[{}]}}"#,
            vec![r#"{"Effect":"Allow","Action":"*","Resource":"*"}"#; 129].join(",")
        );
        assert!(Policy::from_json(&too_many_statements).is_err());

        let max_statements = format!(
            r#"{{"Statement":[{}]}}"#,
            vec![
                r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}"#;
                128
            ]
            .join(",")
        );
        let max_policy = Policy::from_json(&max_statements).unwrap();
        assert!(max_policy.allows("s3:GetObject", "arn:aws:s3:::b/k"));
    }

    #[test]
    fn compiled_matcher_hot_path_sanity() {
        let policy = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": ["arn:aws:s3:::bucket/public/*", "arn:aws:s3:::bucket/*/?.txt"]},
                    {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/public/secret/*"}
                ]
            }"#,
        )
        .unwrap();
        for _ in 0..10_000 {
            assert!(policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/readme.md"));
            assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::bucket/public/secret/key"));
            assert!(policy.allows("s3:ListBucket", "arn:aws:s3:::bucket/a/b/1.txt"));
        }
    }

    #[test]
    fn s3_action_normalized_and_resource_case_sensitive() {
        let policy = Policy::from_json(
            r#"{
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["S3:Get*", "S3:?utObject"],
                        "Resource": "arn:aws:s3:::MyBucket/Prefix/*/?.txt"
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(policy.allows("S3:GETOBJECT", "arn:aws:s3:::MyBucket/Prefix/sub/감.txt"));
        assert!(policy.allows("s3:putobject", "arn:aws:s3:::MyBucket/Prefix/sub/a.txt"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::mybucket/Prefix/sub/감.txt"));
        assert!(!policy.allows("s3:GetObject", "arn:aws:s3:::MyBucket/prefix/sub/감.txt"));
    }
}
