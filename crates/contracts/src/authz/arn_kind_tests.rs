//! #634: IAM-user, event-source-mapping, and owned S3 extraction kinds of the canonical ARN SSOT.

use super::{Arn, S3ArnResource, parse_arn, parse_s3_arn};

#[test]
fn iam_user_kind_builds_canonical_and_wire_and_round_trips_both_partitions() {
    let arn = Arn::iam_user("000000000000", "AKIA0001");
    assert_eq!(arn.to_gamja_arn(), "arn:gamja:iam::root:user/AKIA0001");
    assert_eq!(arn.to_aws_arn(), "arn:aws:iam::000000000000:user/AKIA0001");
    for raw in [arn.to_gamja_arn(), arn.to_aws_arn()] {
        let parsed = parse_arn(&raw).unwrap();
        assert_eq!(parsed.to_gamja_arn(), arn.to_gamja_arn(), "{raw}");
        assert_eq!(parsed.to_aws_arn(), arn.to_aws_arn(), "{raw}");
    }
    for invalid in [
        "arn:gamja:iam::root:user/",
        "arn:gamja:iam::root:user/a/../b",
        "arn:gamja:iam::root:user//x",
        "arn:other:iam::root:user/alice",
        "arn:gamja:iam::BAD NS:user/alice",
    ] {
        assert!(parse_arn(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn event_source_mapping_kind_builds_canonical_and_wire_and_rejects_malformed() {
    let arn = Arn::function_event_source_mapping("us-east-1", "team-a", "1f2e-3d4c_5");
    assert_eq!(
        arn.to_gamja_arn(),
        "arn:gamja:function:us-east-1:team-a:event-source-mapping:1f2e-3d4c_5"
    );
    assert_eq!(
        arn.to_aws_arn(),
        "arn:aws:lambda:us-east-1:team-a:event-source-mapping:1f2e-3d4c_5"
    );
    for raw in [arn.to_gamja_arn(), arn.to_aws_arn()] {
        assert_eq!(parse_arn(&raw).unwrap().to_gamja_arn(), arn.to_gamja_arn());
    }
    let too_long = format!(
        "arn:aws:lambda:us-east-1:team-a:event-source-mapping:{}",
        "a".repeat(129)
    );
    for invalid in [
        "arn:aws:lambda:us-east-1:team-a:event-source-mapping:",
        "arn:aws:lambda:us-east-1:team-a:event-source-mapping:a/b",
        "arn:aws:lambda:us-east-1:team-a:event-source-mapping:a:b",
        "arn:aws:lambda:us-east-1:team-a:mapping:abc",
        too_long.as_str(),
    ] {
        assert!(parse_arn(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn owned_s3_extraction_accepts_both_partitions_and_fails_closed() {
    for raw in [
        "arn:aws:s3:::photos/a/b.png",
        "arn:gamja:s3:::photos/a/b.png",
    ] {
        assert_eq!(
            parse_s3_arn(raw).unwrap(),
            S3ArnResource {
                bucket: "photos".into(),
                key: Some("a/b.png".into()),
            },
            "{raw}"
        );
    }
    assert_eq!(
        parse_s3_arn("arn:gamja:s3:::photos").unwrap(),
        S3ArnResource {
            bucket: "photos".into(),
            key: None,
        }
    );
    assert_eq!(
        Arn::s3_object("photos", "*").to_gamja_arn(),
        "arn:gamja:s3:::photos/*"
    );
    assert_eq!(Arn::s3_bucket("photos").to_aws_arn(), "arn:aws:s3:::photos");
    for invalid in [
        "",
        "s3:::photos/a",
        "arn:other:s3:::photos/a",
        "arn:aws:s3::team-a:photos/a",
        "arn:gamja:s3:us-east-1::photos/a",
        "arn:aws:s3:::photos/../etc",
        "arn:aws:sqs:us-east-1:root:photos",
        "arn:aws:lambda:us-east-1:root:function:photos",
    ] {
        assert!(parse_s3_arn(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn deny_prefix_overlap_is_partition_aware_and_fails_closed() {
    use super::arn_pattern_may_overlap_prefix as overlaps;
    let prefix = "arn:gamja:s3:::bucket-a/";
    for pattern in [
        "*",
        "arn:aws:s3:::bucket-a/private/*",
        "arn:gamja:s3:::bucket-a/private/*",
        "arn:aws:s3:::bucket-a*",
        "arn:aws:s3:::*/private/*",
        "arn:*:s3:::bucket-a/x",
        "arn:aws:s3:::bucket-?/x",
        "arn:aws:s3:::bucket-a/${aws:username}/*",
        "arn:aws:s3:::${aws:PrincipalTag/b}/*",
        "not-an-arn",
    ] {
        assert!(
            overlaps(pattern, prefix),
            "{pattern} must be treated as overlapping"
        );
    }
    for pattern in [
        "arn:aws:s3:::bucket-b/private/*",
        "arn:gamja:s3:::other",
        "arn:aws:sqs:us-east-1:root:bucket-a",
        "arn:aws:lambda:us-east-1:root:function:bucket-a",
    ] {
        assert!(!overlaps(pattern, prefix), "{pattern} is provably disjoint");
    }
}
