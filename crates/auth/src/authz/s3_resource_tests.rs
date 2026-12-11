//! #634: bucket-policy lookup consumes the owned canonical `contracts::authz::parse_s3_arn` extraction.

use super::types::extract_s3_bucket_from_resource;

#[test]
fn bucket_extraction_accepts_canonical_and_aws_wire_s3_arns() {
    for resource in [
        "arn:gamja:s3:::photos",
        "arn:gamja:s3:::photos/a/b.png",
        "arn:aws:s3:::photos/a/b.png",
        "arn:gamja:s3:::photos/*",
    ] {
        assert_eq!(
            extract_s3_bucket_from_resource(resource).as_deref(),
            Some("photos"),
            "{resource}"
        );
    }
}

#[test]
fn bucket_extraction_fails_closed_for_malformed_wrong_service_and_scoped_arns() {
    for resource in [
        "",
        "*",
        "photos/a",
        "arn:other:s3:::photos/a",
        "arn:aws:s3:::",
        "arn:aws:s3:::Bad_Bucket/a",
        "arn:aws:s3:::photos/../a",
        "arn:aws:s3::tenant-b:photos/a",
        "arn:gamja:s3:us-east-1::photos/a",
        "arn:aws:sqs:us-east-1:root:photos",
        "arn:gamja:function:us-east-1:root:function:photos",
    ] {
        assert_eq!(
            extract_s3_bucket_from_resource(resource),
            None,
            "{resource}"
        );
    }
}
