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
    fn policy_semantics_precedence_case_escaping_and_bounds() {
        // Explicit Deny wins regardless of order; default deny for unmatched actions/buckets; unsupported fields rejected.
        let p = Policy::from_json(r#"{"Version":"2012-10-17","Statement":[{"Sid":"Deny","Effect":"Deny","Action":["s3:Get*"],"Resource":"arn:aws:s3:::b/priv/*"},{"Sid":"Allow","Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::b/*"}]}"#).unwrap();
        for (a, r, want) in [
            ("S3:GetObject", "arn:aws:s3:::b/pub/k", true),
            ("S3:GetObject", "arn:aws:s3:::b/priv/k", false),
            ("s3:PutObject", "arn:aws:s3:::b/priv/k", true),
            ("s3:GetObject", "arn:aws:s3:::other/k", false),
            ("iam:PassRole", "arn:aws:s3:::b/pub/k", false),
        ] {
            assert_eq!(p.allows(a, r), want, "{a} {r}");
        }
        for bad in [
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{}}}"#,
            r#"{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*"}}"#,
            &format!(
                r#"{{"Statement":[{}]}}"#,
                vec![r#"{"Effect":"Allow","Action":"*","Resource":"*"}"#; 129].join(",")
            ),
        ] {
            assert!(Policy::from_json(bad).is_err());
        }
        let max = Policy::from_json(&format!(
            r#"{{"Statement":[{}]}}"#,
            vec![
                r#"{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}"#;
                128
            ]
            .join(",")
        ))
        .unwrap();
        assert!(max.allows("s3:GetObject", "arn:aws:s3:::b/k"));

        // Action case-insensitive, resource case-sensitive, literal escapes, and UTF-8 `?`.
        assert!(GlobMatcher::compile("a/*/?.txt").matches::<false>("a/long/path/감.txt"));
        let esc = Policy::from_json(r#"{"Statement":{"Effect":"Allow","Action":["S3:?etObject","S3:List*","S3:?utObject"],"Resource":["arn:aws:s3:::MyB/dir\\file","arn:aws:s3:::MyB/[lit]/?/end","arn:aws:s3:::MyB/m/*/?.bin"]}}"#).unwrap();
        for (a, r, want) in [
            ("S3:GETOBJECT", r"arn:aws:s3:::MyB/dir\file", true),
            ("s3:GetObject", "arn:aws:s3:::MyB/dirfile", false),
            ("s3:listbucket", "arn:aws:s3:::MyB/[lit]/감/end", true),
            ("s3:ListBucket", "arn:aws:s3:::MyB/[lit]/ab/end", false),
            ("s3:putobject", "arn:aws:s3:::MyB/m/x/y/힣.bin", true),
            ("s3:GetObject", "arn:aws:s3:::myb/m/x/y/힣.bin", false),
        ] {
            assert_eq!(esc.allows(a, r), want, "{a} {r}");
        }
    }
}
