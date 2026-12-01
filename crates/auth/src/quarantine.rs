#![forbid(unsafe_code)]
//! S3/IAM quarantine enforcement helpers re-exporting wait-free [`contracts::QuarantineSet`]
//! and canonical [`contracts::iam_actions::is_read_only_s3_action`].

pub use contracts::QuarantineSet;
pub(crate) use contracts::iam_actions::is_read_only_s3_action;

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::iam_actions::s3;

    #[test]
    fn read_only_s3_actions_are_classified_correctly() {
        assert!(is_read_only_s3_action(s3::GET_OBJECT));
        assert!(!is_read_only_s3_action(s3::PUT_OBJECT));
    }
}
