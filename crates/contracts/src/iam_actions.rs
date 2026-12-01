//! Canonical IAM action constants and service classification helpers (Single Source of Truth).
//!
//! All S3, STS, DynamoDB, and GamjaVector authorization checks across `crates/auth` and gateways
//! reference these constants rather than duplicating raw `"<service>:<Action>"` string literals.

/// Logical IAM service namespace recognized by Gamja policy and RBAC engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IamService {
    S3,
    Sts,
    DynamoDb,
    GamjaVector,
}

impl IamService {
    /// Parse a service prefix case-insensitively (e.g. `"s3"`, `"DynamoDB"`, `"STS"`).
    pub fn parse_ignore_ascii_case(service: &str) -> Option<Self> {
        if service.eq_ignore_ascii_case("s3") {
            Some(Self::S3)
        } else if service.eq_ignore_ascii_case("sts") {
            Some(Self::Sts)
        } else if service.eq_ignore_ascii_case("dynamodb") {
            Some(Self::DynamoDb)
        } else if service.eq_ignore_ascii_case("gamjavector") {
            Some(Self::GamjaVector)
        } else {
            None
        }
    }

    /// Canonical lowercase IAM service prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sts => "sts",
            Self::DynamoDb => "dynamodb",
            Self::GamjaVector => "gamjavector",
        }
    }

    /// Wildcard action covering all operations in this service (where supported by IAM policies).
    pub const fn wildcard(self) -> &'static str {
        match self {
            Self::S3 => s3::ALL,
            Self::Sts => "sts:*",
            Self::DynamoDb => dynamodb::ALL,
            Self::GamjaVector => gamjavector::ALL,
        }
    }
}

/// Split an IAM action string (`"<service>:<operation>"`) into its [`IamService`] and operation.
pub fn split_action(action: &str) -> Option<(IamService, &str)> {
    let (service, op) = action.split_once(':')?;
    let service = IamService::parse_ignore_ascii_case(service)?;
    Some((service, op))
}

/// Canonical Amazon S3 IAM action identifiers.
pub mod s3 {
    pub const ALL: &str = "s3:*";

    // Object read/inspection
    pub const GET_OBJECT: &str = "s3:GetObject";
    pub const GET_OBJECT_VERSION: &str = "s3:GetObjectVersion";
    pub const GET_OBJECT_ATTRIBUTES: &str = "s3:GetObjectAttributes";
    pub const GET_OBJECT_TAGGING: &str = "s3:GetObjectTagging";
    pub const HEAD_OBJECT: &str = "s3:HeadObject";

    // Object mutation
    pub const PUT_OBJECT: &str = "s3:PutObject";
    pub const PUT_OBJECT_TAGGING: &str = "s3:PutObjectTagging";
    pub const DELETE_OBJECT: &str = "s3:DeleteObject";
    pub const DELETE_OBJECTS: &str = "s3:DeleteObjects";
    pub const DELETE_OBJECT_TAGGING: &str = "s3:DeleteObjectTagging";
    pub const ABORT_MULTIPART_UPLOAD: &str = "s3:AbortMultipartUpload";

    // Bucket & multipart listing/inspection
    pub const LIST_ALL_MY_BUCKETS: &str = "s3:ListAllMyBuckets";
    pub const LIST_BUCKET: &str = "s3:ListBucket";
    pub const LIST_BUCKET_VERSIONS: &str = "s3:ListBucketVersions";
    pub const LIST_BUCKET_MULTIPART_UPLOADS: &str = "s3:ListBucketMultipartUploads";
    pub const LIST_MULTIPART_UPLOAD_PARTS: &str = "s3:ListMultipartUploadParts";
    pub const GET_BUCKET_LOCATION: &str = "s3:GetBucketLocation";
    pub const HEAD_BUCKET: &str = "s3:HeadBucket";

    // Bucket mutation & policy
    pub const CREATE_BUCKET: &str = "s3:CreateBucket";
    pub const DELETE_BUCKET: &str = "s3:DeleteBucket";
    pub const GET_BUCKET_POLICY: &str = "s3:GetBucketPolicy";
    pub const PUT_BUCKET_POLICY: &str = "s3:PutBucketPolicy";
    pub const DELETE_BUCKET_POLICY: &str = "s3:DeleteBucketPolicy";
}

/// Canonical AWS STS IAM action identifiers.
pub mod sts {
    pub const ASSUME_ROLE: &str = "sts:AssumeRole";
    pub const GET_CALLER_IDENTITY: &str = "sts:GetCallerIdentity";
}

/// Canonical DynamoDB / Table IAM action identifiers.
pub mod dynamodb {
    pub const ALL: &str = "dynamodb:*";

    pub const CREATE_TABLE: &str = "dynamodb:CreateTable";
    pub const DESCRIBE_TABLE: &str = "dynamodb:DescribeTable";
    pub const LIST_TABLES: &str = "dynamodb:ListTables";
    pub const UPDATE_TABLE: &str = "dynamodb:UpdateTable";
    pub const DELETE_TABLE: &str = "dynamodb:DeleteTable";

    pub const GET_ITEM: &str = "dynamodb:GetItem";
    pub const PUT_ITEM: &str = "dynamodb:PutItem";
    pub const UPDATE_ITEM: &str = "dynamodb:UpdateItem";
    pub const DELETE_ITEM: &str = "dynamodb:DeleteItem";
    pub const QUERY: &str = "dynamodb:Query";
    pub const SCAN: &str = "dynamodb:Scan";
    pub const BATCH_GET_ITEM: &str = "dynamodb:BatchGetItem";
    pub const BATCH_WRITE_ITEM: &str = "dynamodb:BatchWriteItem";
    pub const TRANSACT_WRITE_ITEMS: &str = "dynamodb:TransactWriteItems";
}

/// Canonical GamjaVector IAM action identifiers.
pub mod gamjavector {
    pub const ALL: &str = "gamjavector:*";

    pub const QUERY: &str = "gamjavector:Query";
    pub const QUERY_VECTORS: &str = "gamjavector:QueryVectors";
    pub const HYBRID_SEARCH: &str = "gamjavector:HybridSearch";
    pub const MULTI_VECTOR_SEARCH: &str = "gamjavector:MultiVectorSearch";
    pub const SEARCH: &str = "gamjavector:Search";
    pub const GET_VECTORS: &str = "gamjavector:GetVectors";
    pub const DESCRIBE_INDEX: &str = "gamjavector:DescribeIndex";
    pub const LIST_INDEXES: &str = "gamjavector:ListIndexes";

    pub const COMPACT_VECTORS: &str = "gamjavector:CompactVectors";
    pub const UPSERT_VECTORS: &str = "gamjavector:UpsertVectors";
    pub const PUT_VECTORS: &str = "gamjavector:PutVectors";
    pub const UPDATE_VECTORS: &str = "gamjavector:UpdateVectors";
    pub const CREATE_INDEX: &str = "gamjavector:CreateIndex";
    pub const DELETE_VECTORS: &str = "gamjavector:DeleteVectors";
    pub const DELETE_INDEX: &str = "gamjavector:DeleteIndex";
}

/// All strictly read-only S3 inspection actions permitted when quarantine does not block reads.
pub const READ_ONLY_S3_ACTIONS: &[&str] = &[
    s3::GET_OBJECT,
    s3::GET_OBJECT_VERSION,
    s3::GET_OBJECT_ATTRIBUTES,
    s3::GET_OBJECT_TAGGING,
    s3::GET_BUCKET_LOCATION,
    s3::LIST_BUCKET,
    s3::LIST_BUCKET_VERSIONS,
    s3::LIST_BUCKET_MULTIPART_UPLOADS,
    s3::LIST_MULTIPART_UPLOAD_PARTS,
    s3::LIST_ALL_MY_BUCKETS,
    s3::HEAD_OBJECT,
    s3::HEAD_BUCKET,
];

/// Returns `true` when an S3/IAM action string is strictly read-only inspection.
///
/// Used as the single source of truth by both `crates/auth` quarantine enforcement and
/// `apps/gw-s3` SigV4 shield credential authorization.
pub fn is_read_only_s3_action(action: &str) -> bool {
    matches!(
        action,
        s3::GET_OBJECT
            | s3::GET_OBJECT_VERSION
            | s3::GET_OBJECT_ATTRIBUTES
            | s3::GET_OBJECT_TAGGING
            | s3::GET_BUCKET_LOCATION
            | s3::LIST_BUCKET
            | s3::LIST_BUCKET_VERSIONS
            | s3::LIST_BUCKET_MULTIPART_UPLOADS
            | s3::LIST_MULTIPART_UPLOAD_PARTS
            | s3::LIST_ALL_MY_BUCKETS
            | s3::HEAD_OBJECT
            | s3::HEAD_BUCKET
    )
}

/// Normalize an S3 operation name (without the `s3:` prefix) case-insensitively to its
/// canonical RBAC-mapped `"s3:<Action>"` constant.
pub fn canonical_s3_rbac_action(op: &str) -> Option<&'static str> {
    const RBAC_S3_ACTIONS: &[&str] = &[
        s3::LIST_ALL_MY_BUCKETS,
        s3::LIST_BUCKET,
        s3::CREATE_BUCKET,
        s3::DELETE_BUCKET,
        s3::GET_BUCKET_LOCATION,
        s3::LIST_BUCKET_MULTIPART_UPLOADS,
        s3::LIST_MULTIPART_UPLOAD_PARTS,
        s3::GET_OBJECT,
        s3::HEAD_OBJECT,
        s3::PUT_OBJECT,
        s3::ABORT_MULTIPART_UPLOAD,
        s3::DELETE_OBJECT,
    ];
    RBAC_S3_ACTIONS.iter().copied().find(|action| {
        action
            .strip_prefix("s3:")
            .is_some_and(|name| op.eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_s3_classification_matches_constant_table() {
        for &action in READ_ONLY_S3_ACTIONS {
            assert!(is_read_only_s3_action(action), "{action} must be read-only");
        }
        for mutating in [
            s3::PUT_OBJECT,
            s3::DELETE_OBJECT,
            s3::DELETE_OBJECTS,
            s3::CREATE_BUCKET,
            s3::DELETE_BUCKET,
            s3::ABORT_MULTIPART_UPLOAD,
            s3::PUT_BUCKET_POLICY,
            s3::ALL,
            sts::ASSUME_ROLE,
            dynamodb::PUT_ITEM,
        ] {
            assert!(
                !is_read_only_s3_action(mutating),
                "{mutating} must not be read-only"
            );
        }
    }

    #[test]
    fn service_splitting_and_canonical_s3_normalization_are_case_insensitive() {
        assert_eq!(
            split_action("S3:GetObject"),
            Some((IamService::S3, "GetObject"))
        );
        assert_eq!(
            split_action("DynamoDB:PutItem"),
            Some((IamService::DynamoDb, "PutItem"))
        );
        assert_eq!(
            split_action("GamjaVector:QueryVectors"),
            Some((IamService::GamjaVector, "QueryVectors"))
        );
        assert_eq!(
            split_action("STS:AssumeRole"),
            Some((IamService::Sts, "AssumeRole"))
        );
        assert_eq!(split_action("ec2:RunInstances"), None);
        assert_eq!(split_action("invalid"), None);

        assert_eq!(canonical_s3_rbac_action("getobject"), Some(s3::GET_OBJECT));
        assert_eq!(
            canonical_s3_rbac_action("LISTALLMYBUCKETS"),
            Some(s3::LIST_ALL_MY_BUCKETS)
        );
        assert_eq!(
            canonical_s3_rbac_action("AbortMultipartUpload"),
            Some(s3::ABORT_MULTIPART_UPLOAD)
        );
        assert_eq!(canonical_s3_rbac_action("UnknownOp"), None);
    }
}
