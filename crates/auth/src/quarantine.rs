#![forbid(unsafe_code)]
//! S3/IAM quarantine enforcement helpers re-exporting wait-free [`contracts::QuarantineSet`].

pub use contracts::QuarantineSet;

/// Returns `true` when an S3/IAM action string is strictly read-only inspection.
pub(crate) fn is_read_only_s3_action(action: &str) -> bool {
    matches!(
        action,
        "s3:GetObject"
            | "s3:GetObjectVersion"
            | "s3:GetObjectAttributes"
            | "s3:GetObjectTagging"
            | "s3:GetBucketLocation"
            | "s3:ListBucket"
            | "s3:ListBucketVersions"
            | "s3:ListBucketMultipartUploads"
            | "s3:ListMultipartUploadParts"
            | "s3:ListAllMyBuckets"
            | "s3:HeadObject"
            | "s3:HeadBucket"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_s3_actions_are_classified_correctly() {
        assert!(is_read_only_s3_action("s3:GetObject"));
        assert!(!is_read_only_s3_action("s3:PutObject"));
    }
}
