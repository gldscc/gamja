//! Canonical IAM action constants, typed `ActionSpec` catalog, and classification helpers (SSOT).
//!
//! All S3, STS, DynamoDB, Vector, IAM, Registry, WebDAV, control-plane, and internal peer
//! authorization checks reference this catalog rather than duplicating raw action literals.

/// Typed metadata describing one canonical IAM action in [`ACTION_CATALOG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionSpec {
    pub name: &'static str,
    pub resource_type: &'static str,
    pub read_only: bool,
    pub context_keys: &'static [&'static str],
}

/// Logical IAM service namespace recognized by Stage-1 legacy RBAC helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IamService {
    S3,
    Sts,
    DynamoDb,
    GamjaVector,
}

impl IamService {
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
            Self::Sts => sts::ALL,
            Self::DynamoDb => dynamodb::ALL,
            Self::GamjaVector => gamjavector::ALL,
        }
    }
}

/// Canonical Amazon S3 IAM action identifiers.
pub mod s3 {
    pub const ALL: &str = "s3:*";
    pub const GET_OBJECT: &str = "s3:GetObject";
    pub const GET_OBJECT_VERSION: &str = "s3:GetObjectVersion";
    pub const GET_OBJECT_ATTRIBUTES: &str = "s3:GetObjectAttributes";
    pub const GET_OBJECT_TAGGING: &str = "s3:GetObjectTagging";
    pub const HEAD_OBJECT: &str = "s3:HeadObject";
    pub const PUT_OBJECT: &str = "s3:PutObject";
    pub const PUT_OBJECT_TAGGING: &str = "s3:PutObjectTagging";
    pub const DELETE_OBJECT: &str = "s3:DeleteObject";
    pub const DELETE_OBJECTS: &str = "s3:DeleteObjects";
    pub const DELETE_OBJECT_TAGGING: &str = "s3:DeleteObjectTagging";
    pub const ABORT_MULTIPART_UPLOAD: &str = "s3:AbortMultipartUpload";
    pub const LIST_ALL_MY_BUCKETS: &str = "s3:ListAllMyBuckets";
    pub const LIST_BUCKET: &str = "s3:ListBucket";
    pub const LIST_BUCKET_VERSIONS: &str = "s3:ListBucketVersions";
    pub const LIST_BUCKET_MULTIPART_UPLOADS: &str = "s3:ListBucketMultipartUploads";
    pub const LIST_MULTIPART_UPLOAD_PARTS: &str = "s3:ListMultipartUploadParts";
    pub const GET_BUCKET_LOCATION: &str = "s3:GetBucketLocation";
    pub const HEAD_BUCKET: &str = "s3:HeadBucket";
    pub const CREATE_BUCKET: &str = "s3:CreateBucket";
    pub const DELETE_BUCKET: &str = "s3:DeleteBucket";
    pub const GET_BUCKET_POLICY: &str = "s3:GetBucketPolicy";
    pub const PUT_BUCKET_POLICY: &str = "s3:PutBucketPolicy";
    pub const DELETE_BUCKET_POLICY: &str = "s3:DeleteBucketPolicy";
    pub const GET_BUCKET_NOTIFICATION: &str = "s3:GetBucketNotification";
    pub const PUT_BUCKET_NOTIFICATION: &str = "s3:PutBucketNotification";
}

/// Canonical Amazon SQS IAM action identifiers.
pub mod sqs {
    pub const ALL: &str = "sqs:*";
    pub const CREATE_QUEUE: &str = "sqs:CreateQueue";
    pub const DELETE_QUEUE: &str = "sqs:DeleteQueue";
    pub const GET_QUEUE_URL: &str = "sqs:GetQueueUrl";
    pub const GET_QUEUE_ATTRIBUTES: &str = "sqs:GetQueueAttributes";
    pub const SET_QUEUE_ATTRIBUTES: &str = "sqs:SetQueueAttributes";
    pub const LIST_QUEUES: &str = "sqs:ListQueues";
    pub const PURGE_QUEUE: &str = "sqs:PurgeQueue";
    pub const SEND_MESSAGE: &str = "sqs:SendMessage";
    pub const SEND_MESSAGE_BATCH: &str = "sqs:SendMessageBatch";
    pub const RECEIVE_MESSAGE: &str = "sqs:ReceiveMessage";
    pub const DELETE_MESSAGE: &str = "sqs:DeleteMessage";
    pub const DELETE_MESSAGE_BATCH: &str = "sqs:DeleteMessageBatch";
    pub const CHANGE_MESSAGE_VISIBILITY: &str = "sqs:ChangeMessageVisibility";
    pub const CHANGE_MESSAGE_VISIBILITY_BATCH: &str = "sqs:ChangeMessageVisibilityBatch";
    pub const ADD_PERMISSION: &str = "sqs:AddPermission";
    pub const REMOVE_PERMISSION: &str = "sqs:RemovePermission";
    pub const TAG_QUEUE: &str = "sqs:TagQueue";
    pub const UNTAG_QUEUE: &str = "sqs:UntagQueue";
    pub const LIST_QUEUE_TAGS: &str = "sqs:ListQueueTags";
    pub const LIST_DEAD_LETTER_SOURCE_QUEUES: &str = "sqs:ListDeadLetterSourceQueues";
    pub const START_MESSAGE_MOVE_TASK: &str = "sqs:StartMessageMoveTask";
    pub const CANCEL_MESSAGE_MOVE_TASK: &str = "sqs:CancelMessageMoveTask";
    pub const LIST_MESSAGE_MOVE_TASKS: &str = "sqs:ListMessageMoveTasks";
}

/// Canonical AWS STS IAM action identifiers.
pub mod sts {
    pub const ALL: &str = "sts:*";
    pub const ASSUME_ROLE: &str = "sts:AssumeRole";
    pub const ASSUME_ROLE_WITH_WEB_IDENTITY: &str = "sts:AssumeRoleWithWebIdentity";
    pub const TAG_SESSION: &str = "sts:TagSession";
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
    pub const TRANSACT_GET_ITEMS: &str = "dynamodb:TransactGetItems";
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

/// Canonical `vector:*` IAM action identifiers (aliased alongside `gamjavector:*`).
pub mod vector {
    pub const ALL: &str = "vector:*";
    pub const QUERY: &str = "vector:Query";
    pub const QUERY_VECTORS: &str = "vector:QueryVectors";
    pub const HYBRID_SEARCH: &str = "vector:HybridSearch";
    pub const MULTI_VECTOR_SEARCH: &str = "vector:MultiVectorSearch";
    pub const SEARCH: &str = "vector:Search";
    pub const GET_VECTORS: &str = "vector:GetVectors";
    pub const DESCRIBE_INDEX: &str = "vector:DescribeIndex";
    pub const LIST_INDEXES: &str = "vector:ListIndexes";
    pub const COMPACT_VECTORS: &str = "vector:CompactVectors";
    pub const UPSERT_VECTORS: &str = "vector:UpsertVectors";
    pub const PUT_VECTORS: &str = "vector:PutVectors";
    pub const UPDATE_VECTORS: &str = "vector:UpdateVectors";
    pub const CREATE_INDEX: &str = "vector:CreateIndex";
    pub const DELETE_VECTORS: &str = "vector:DeleteVectors";
    pub const DELETE_INDEX: &str = "vector:DeleteIndex";
}

/// Canonical internal SPIFFE mTLS peer-to-peer RPC actions.
pub mod peer {
    pub const RPC_INVOKE: &str = "peer:RpcInvoke";
    pub const AGENT_ADMIN: &str = "peer:AgentAdmin";
    pub const BLOCK_ADMIN: &str = "peer:BlockAdmin";
    pub const OBJECT_SCOPE: &str = "peer:ObjectScope";
    pub const STATE_READ: &str = "peer:StateRead";
    pub const STATE_WRITE: &str = "peer:StateWrite";
    pub const CATALOG_CREATE: &str = "peer:CatalogCreate";
    pub const CATALOG_DELETE: &str = "peer:CatalogDelete";
    pub const COMPACT_VECTORS: &str = "peer:CompactVectors";
    pub const CONSENSUS: &str = "peer:Consensus";
    pub const PLATFORM_TABLE_READ: &str = "peer:PlatformTableRead";
    pub const PLATFORM_TABLE_WRITE: &str = "peer:PlatformTableWrite";
}

/// Canonical Gamja platform-level IAM actions.
pub mod gamja {
    pub const INSPECT_PLATFORM_TABLE: &str = "gamja:InspectPlatformTable";
}

const S3_OBJ_TAG_KEYS: &[&str] = &["s3:ExistingObjectTag/*", "aws:ResourceTag/*"];
const S3_PUT_TAG_KEYS: &[&str] = &[
    "aws:RequestTag/*",
    "aws:TagKeys",
    "s3:ExistingObjectTag/*",
    "aws:ResourceTag/*",
];
const S3_LIST_KEYS: &[&str] = &["s3:prefix", "s3:delimiter", "s3:max-keys"];
const DDB_ITEM_KEYS: &[&str] = &["dynamodb:LeadingKeys"];
const TAG_REQ_KEYS: &[&str] = &["aws:RequestTag/*", "aws:TagKeys"];
const STS_ASSUME_KEYS: &[&str] = &[
    "sts:ExternalId",
    "sts:RoleSessionName",
    "sts:SourceIdentity",
    "aws:RequestTag/*",
    "aws:TagKeys",
    "gamja:target_role_name",
];
const STS_OIDC_KEYS: &[&str] = &[
    "sts:RoleSessionName",
    "sts:SourceIdentity",
    "aws:RequestTag/*",
    "aws:TagKeys",
    "gamja:issuer",
    "gamja:sub",
    "gamja:aud",
    "gamja:claim/*",
    "gamja:target_role_name",
    "gamja:email_verified",
];

const fn spec(
    name: &'static str,
    resource_type: &'static str,
    read_only: bool,
    context_keys: &'static [&'static str],
) -> ActionSpec {
    ActionSpec {
        name,
        resource_type,
        read_only,
        context_keys,
    }
}

/// Known IAM service prefixes recognized by the policy compiler.
pub const KNOWN_SERVICES: &[&str] = &[
    "s3",
    "sqs",
    "dynamodb",
    "vector",
    "gamjavector",
    "sts",
    "iam",
    "registry",
    "webdav",
    "volumes",
    "tables-console",
    "devices",
    "nodes",
    "replication",
    "storage",
    "system",
    "cluster",
    "audit",
    "autopilot",
    "shield",
    "peer",
    "gamja",
];

/// Complete typed catalog of every non-wildcard action recognized by Gamja Authz.
pub const ACTION_CATALOG: &[ActionSpec] = &[
    // s3
    spec(s3::GET_OBJECT, "object", true, S3_OBJ_TAG_KEYS),
    spec(s3::GET_OBJECT_VERSION, "object", true, S3_OBJ_TAG_KEYS),
    spec(s3::GET_OBJECT_ATTRIBUTES, "object", true, S3_OBJ_TAG_KEYS),
    spec(s3::GET_OBJECT_TAGGING, "object", true, S3_OBJ_TAG_KEYS),
    spec(s3::HEAD_OBJECT, "object", true, S3_OBJ_TAG_KEYS),
    spec(s3::PUT_OBJECT, "object", false, S3_PUT_TAG_KEYS),
    spec(s3::PUT_OBJECT_TAGGING, "object", false, S3_PUT_TAG_KEYS),
    spec(s3::DELETE_OBJECT, "object", false, S3_OBJ_TAG_KEYS),
    spec(s3::DELETE_OBJECTS, "bucket", false, &[]),
    spec(s3::DELETE_OBJECT_TAGGING, "object", false, S3_OBJ_TAG_KEYS),
    spec(s3::ABORT_MULTIPART_UPLOAD, "object", false, &[]),
    spec(s3::LIST_ALL_MY_BUCKETS, "account", true, &[]),
    spec(s3::LIST_BUCKET, "bucket", true, S3_LIST_KEYS),
    spec(s3::LIST_BUCKET_VERSIONS, "bucket", true, S3_LIST_KEYS),
    spec(
        s3::LIST_BUCKET_MULTIPART_UPLOADS,
        "bucket",
        true,
        S3_LIST_KEYS,
    ),
    spec(s3::LIST_MULTIPART_UPLOAD_PARTS, "object", true, &[]),
    spec(s3::GET_BUCKET_LOCATION, "bucket", true, &[]),
    spec(s3::HEAD_BUCKET, "bucket", true, &[]),
    spec(s3::CREATE_BUCKET, "bucket", false, TAG_REQ_KEYS),
    spec(s3::DELETE_BUCKET, "bucket", false, &[]),
    spec(s3::GET_BUCKET_POLICY, "bucket", true, &[]),
    spec(s3::PUT_BUCKET_POLICY, "bucket", false, &[]),
    spec(s3::DELETE_BUCKET_POLICY, "bucket", false, &[]),
    spec(s3::GET_BUCKET_NOTIFICATION, "bucket", true, &[]),
    spec(s3::PUT_BUCKET_NOTIFICATION, "bucket", false, &[]),
    // sqs
    spec(sqs::CREATE_QUEUE, "queue", false, TAG_REQ_KEYS),
    spec(sqs::DELETE_QUEUE, "queue", false, &[]),
    spec(sqs::GET_QUEUE_URL, "queue", true, &[]),
    spec(sqs::GET_QUEUE_ATTRIBUTES, "queue", true, &[]),
    spec(sqs::SET_QUEUE_ATTRIBUTES, "queue", false, &[]),
    spec(sqs::LIST_QUEUES, "account", true, &[]),
    spec(sqs::PURGE_QUEUE, "queue", false, &[]),
    spec(sqs::SEND_MESSAGE, "queue", false, &[]),
    spec(sqs::SEND_MESSAGE_BATCH, "queue", false, &[]),
    spec(sqs::RECEIVE_MESSAGE, "queue", false, &[]),
    spec(sqs::DELETE_MESSAGE, "queue", false, &[]),
    spec(sqs::DELETE_MESSAGE_BATCH, "queue", false, &[]),
    spec(sqs::CHANGE_MESSAGE_VISIBILITY, "queue", false, &[]),
    spec(sqs::CHANGE_MESSAGE_VISIBILITY_BATCH, "queue", false, &[]),
    spec(sqs::ADD_PERMISSION, "queue", false, &[]),
    spec(sqs::REMOVE_PERMISSION, "queue", false, &[]),
    spec(sqs::TAG_QUEUE, "queue", false, TAG_REQ_KEYS),
    spec(sqs::UNTAG_QUEUE, "queue", false, TAG_REQ_KEYS),
    spec(sqs::LIST_QUEUE_TAGS, "queue", true, &[]),
    spec(sqs::LIST_DEAD_LETTER_SOURCE_QUEUES, "queue", true, &[]),
    spec(sqs::START_MESSAGE_MOVE_TASK, "queue", false, &[]),
    spec(sqs::CANCEL_MESSAGE_MOVE_TASK, "queue", false, &[]),
    spec(sqs::LIST_MESSAGE_MOVE_TASKS, "queue", true, &[]),
    // dynamodb
    spec(dynamodb::CREATE_TABLE, "table", false, TAG_REQ_KEYS),
    spec(dynamodb::DESCRIBE_TABLE, "table", true, &[]),
    spec(dynamodb::LIST_TABLES, "account", true, &[]),
    spec(dynamodb::UPDATE_TABLE, "table", false, &[]),
    spec(dynamodb::DELETE_TABLE, "table", false, &[]),
    spec(dynamodb::GET_ITEM, "table", true, DDB_ITEM_KEYS),
    spec(dynamodb::PUT_ITEM, "table", false, DDB_ITEM_KEYS),
    spec(dynamodb::UPDATE_ITEM, "table", false, DDB_ITEM_KEYS),
    spec(dynamodb::DELETE_ITEM, "table", false, DDB_ITEM_KEYS),
    spec(dynamodb::QUERY, "table", true, DDB_ITEM_KEYS),
    spec(dynamodb::SCAN, "table", true, &[]),
    spec(dynamodb::BATCH_GET_ITEM, "table", true, DDB_ITEM_KEYS),
    spec(dynamodb::BATCH_WRITE_ITEM, "table", false, DDB_ITEM_KEYS),
    spec(dynamodb::TRANSACT_GET_ITEMS, "table", true, DDB_ITEM_KEYS),
    spec(
        dynamodb::TRANSACT_WRITE_ITEMS,
        "table",
        false,
        DDB_ITEM_KEYS,
    ),
    // vector + gamjavector
    spec(vector::QUERY, "index", true, &[]),
    spec(vector::QUERY_VECTORS, "index", true, &[]),
    spec(vector::HYBRID_SEARCH, "index", true, &[]),
    spec(vector::MULTI_VECTOR_SEARCH, "index", true, &[]),
    spec(vector::SEARCH, "index", true, &[]),
    spec(vector::GET_VECTORS, "index", true, &[]),
    spec(vector::DESCRIBE_INDEX, "index", true, &[]),
    spec(vector::LIST_INDEXES, "account", true, &[]),
    spec(vector::COMPACT_VECTORS, "index", false, &[]),
    spec(vector::UPSERT_VECTORS, "index", false, &[]),
    spec(vector::PUT_VECTORS, "index", false, &[]),
    spec(vector::UPDATE_VECTORS, "index", false, &[]),
    spec(vector::CREATE_INDEX, "index", false, TAG_REQ_KEYS),
    spec(vector::DELETE_VECTORS, "index", false, &[]),
    spec(vector::DELETE_INDEX, "index", false, &[]),
    spec(gamjavector::QUERY, "index", true, &[]),
    spec(gamjavector::QUERY_VECTORS, "index", true, &[]),
    spec(gamjavector::HYBRID_SEARCH, "index", true, &[]),
    spec(gamjavector::MULTI_VECTOR_SEARCH, "index", true, &[]),
    spec(gamjavector::SEARCH, "index", true, &[]),
    spec(gamjavector::GET_VECTORS, "index", true, &[]),
    spec(gamjavector::DESCRIBE_INDEX, "index", true, &[]),
    spec(gamjavector::LIST_INDEXES, "account", true, &[]),
    spec(gamjavector::COMPACT_VECTORS, "index", false, &[]),
    spec(gamjavector::UPSERT_VECTORS, "index", false, &[]),
    spec(gamjavector::PUT_VECTORS, "index", false, &[]),
    spec(gamjavector::UPDATE_VECTORS, "index", false, &[]),
    spec(gamjavector::CREATE_INDEX, "index", false, TAG_REQ_KEYS),
    spec(gamjavector::DELETE_VECTORS, "index", false, &[]),
    spec(gamjavector::DELETE_INDEX, "index", false, &[]),
    // sts
    spec(sts::ASSUME_ROLE, "role", false, STS_ASSUME_KEYS),
    spec(
        sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
        "role",
        false,
        STS_OIDC_KEYS,
    ),
    spec(sts::TAG_SESSION, "role", false, TAG_REQ_KEYS),
    spec(sts::GET_CALLER_IDENTITY, "account", true, &[]),
    // iam
    spec("iam:CreateNamespace", "namespace", false, &[]),
    spec("iam:GetNamespace", "namespace", true, &[]),
    spec("iam:ListNamespaces", "account", true, &[]),
    spec("iam:UpdateNamespace", "namespace", false, &[]),
    spec("iam:DeleteNamespace", "namespace", false, &[]),
    spec("iam:PutNamespaceBoundary", "namespace", false, &[]),
    spec("iam:DeleteNamespaceBoundary", "namespace", false, &[]),
    spec("iam:CreatePolicy", "policy", false, &[]),
    spec("iam:GetPolicy", "policy", true, &[]),
    spec("iam:ListPolicies", "namespace", true, &[]),
    spec("iam:UpdatePolicy", "policy", false, &[]),
    spec("iam:DeletePolicy", "policy", false, &[]),
    spec("iam:CreateRole", "role", false, TAG_REQ_KEYS),
    spec("iam:GetRole", "role", true, &[]),
    spec("iam:ListRoles", "namespace", true, &[]),
    spec("iam:UpdateRole", "role", false, &[]),
    spec("iam:DeleteRole", "role", false, &[]),
    spec("iam:AttachRolePolicy", "role", false, &[]),
    spec("iam:DetachRolePolicy", "role", false, &[]),
    spec("iam:PutRolePolicy", "role", false, &[]),
    spec("iam:DeleteRolePolicy", "role", false, &[]),
    spec("iam:PassRole", "role", false, &["gamja:target_role_name"]),
    spec("iam:CreateServiceAccount", "service-account", false, &[]),
    spec("iam:GetServiceAccount", "service-account", true, &[]),
    spec("iam:ListServiceAccounts", "namespace", true, &[]),
    spec("iam:DeleteServiceAccount", "service-account", false, &[]),
    spec("iam:RotateServiceAccount", "service-account", false, &[]),
    spec("iam:CreateAccessKey", "static-key", false, &[]),
    spec("iam:ListAccessKeys", "account", true, &[]),
    spec("iam:DeleteAccessKey", "static-key", false, &[]),
    spec("iam:SimulatePrincipalPolicy", "role", true, &[]),
    spec("iam:GetAccountSummary", "account", true, &[]),
    // registry
    spec("registry:Discover", "registry", true, &[]),
    spec("registry:Catalog", "registry", true, &[]),
    spec("registry:Pull", "repository", true, &[]),
    spec("registry:Push", "repository", false, &[]),
    spec("registry:Delete", "repository", false, &[]),
    // webdav
    spec("webdav:Read", "share", true, &[]),
    spec("webdav:List", "share", true, &[]),
    spec("webdav:Write", "share", false, &[]),
    spec("webdav:Delete", "share", false, &[]),
    spec("webdav:Lock", "share", false, &[]),
    // volumes
    spec("volumes:List", "volume", true, &[]),
    spec("volumes:Get", "volume", true, &[]),
    spec("volumes:Create", "volume", false, &[]),
    spec("volumes:Delete", "volume", false, &[]),
    spec("volumes:Attach", "volume", false, &[]),
    spec("volumes:Detach", "volume", false, &[]),
    spec("volumes:Snapshot", "volume", false, &[]),
    spec("volumes:Branch", "volume", false, &[]),
    spec("volumes:Merge", "volume", false, &[]),
    spec("volumes:Promote", "volume", false, &[]),
    // tables-console
    spec("tables-console:List", "table", true, &[]),
    spec("tables-console:Describe", "table", true, &[]),
    spec("tables-console:Create", "table", false, &[]),
    spec("tables-console:Delete", "table", false, &[]),
    spec("tables-console:Query", "table", true, &[]),
    spec("tables-console:Write", "table", false, &[]),
    spec("tables-console:Branch", "table", false, &[]),
    spec("tables-console:Split", "table", false, &[]),
    spec("tables-console:Compact", "table", false, &[]),
    // devices
    spec("devices:List", "device", true, &[]),
    spec("devices:Get", "device", true, &[]),
    spec("devices:Add", "device", false, &[]),
    spec("devices:Remove", "device", false, &[]),
    spec("devices:Replace", "device", false, &[]),
    spec("devices:Drain", "device", false, &[]),
    spec("devices:Format", "device", false, &[]),
    spec("devices:Operate", "device", false, &[]),
    // nodes
    spec("nodes:List", "node", true, &[]),
    spec("nodes:Get", "node", true, &[]),
    spec("nodes:Cordon", "node", false, &[]),
    spec("nodes:Uncordon", "node", false, &[]),
    spec("nodes:Drain", "node", false, &[]),
    spec("nodes:Maintenance", "node", false, &[]),
    spec("nodes:Decommission", "node", false, &[]),
    spec("nodes:Enroll", "node", false, &[]),
    spec("nodes:Revoke", "node", false, &[]),
    // replication
    spec("replication:Status", "group", true, &[]),
    spec("replication:ListGroups", "group", true, &[]),
    spec("replication:StepDown", "group", false, &[]),
    spec("replication:Promote", "group", false, &[]),
    spec("replication:Reconcile", "group", false, &[]),
    spec("replication:ForceRecover", "group", false, &[]),
    spec("replication:RebalanceThrottle", "group", false, &[]),
    spec("replication:ScrubIops", "group", false, &[]),
    spec("replication:SealSegment", "group", false, &[]),
    spec("replication:ChangeErasurePolicy", "group", false, &[]),
    // storage
    spec("storage:Status", "storage", true, &[]),
    spec("storage:ListBuckets", "storage", true, &[]),
    spec("storage:ListShares", "storage", true, &[]),
    spec("storage:CreateShare", "share", false, &[]),
    spec("storage:DeleteShare", "share", false, &[]),
    spec("storage:TriggerGc", "storage", false, &[]),
    spec("storage:Scrub", "storage", false, &[]),
    spec("storage:IlmGet", "storage", true, &[]),
    spec("storage:IlmPut", "storage", false, &[]),
    spec("storage:QuotaGet", "storage", true, &[]),
    spec("storage:QuotaPut", "storage", false, &[]),
    spec("storage:ProjectionList", "projection", true, &[]),
    spec("storage:ProjectionManage", "projection", false, &[]),
    spec("storage:AutoRagList", "autorag", true, &[]),
    spec("storage:AutoRagManage", "autorag", false, &[]),
    spec("storage:BranchManage", "branch", false, &[]),
    // system
    spec("system:Status", "system", true, &[]),
    spec("system:Health", "system", true, &[]),
    spec("system:Metrics", "system", true, &[]),
    spec("system:Doctor", "system", true, &[]),
    spec("system:ConfigGet", "system", true, &[]),
    spec("system:ConfigPut", "system", false, &[]),
    spec("system:Upgrade", "system", false, &[]),
    // cluster
    spec("cluster:Snapshot", "cluster", true, &[]),
    spec("cluster:Topology", "cluster", true, &[]),
    spec("cluster:JoinTokenIssue", "cluster", false, &[]),
    spec("cluster:JoinTokenList", "cluster", true, &[]),
    spec("cluster:JoinTokenRevoke", "cluster", false, &[]),
    spec("cluster:RackDrain", "cluster", false, &[]),
    spec("cluster:EventsRead", "cluster", true, &[]),
    spec("cluster:HooksManage", "cluster", false, &[]),
    spec("cluster:ExternalAuthGet", "cluster", true, &[]),
    spec("cluster:ExternalAuthPut", "cluster", false, &[]),
    // audit
    spec("audit:List", "audit", true, &[]),
    spec("audit:Export", "audit", true, &[]),
    spec("audit:Verify", "audit", true, &[]),
    // autopilot
    spec("autopilot:Status", "autopilot", true, &[]),
    spec("autopilot:ListActions", "autopilot", true, &[]),
    spec("autopilot:Approve", "autopilot", false, &[]),
    spec("autopilot:Reject", "autopilot", false, &[]),
    spec("autopilot:Configure", "autopilot", false, &[]),
    spec("autopilot:Ingest", "autopilot", false, &[]),
    // shield
    spec("shield:Status", "shield", true, &[]),
    spec("shield:PolicyGet", "shield", true, &[]),
    spec("shield:PolicyPut", "shield", false, &[]),
    spec("shield:QuarantineList", "shield", true, &[]),
    spec("shield:Quarantine", "shield", false, &[]),
    spec("shield:Unquarantine", "shield", false, &[]),
    spec("shield:WormSeal", "shield", false, &[]),
    spec("shield:WormRestore", "shield", false, &[]),
    spec("shield:WormDelete", "shield", false, &[]),
    // peer (internal SPIFFE mTLS policies)
    spec(peer::RPC_INVOKE, "rpc", false, &[]),
    spec(
        peer::AGENT_ADMIN,
        "rpc",
        false,
        &["gamja:allow_console_admin"],
    ),
    spec(peer::BLOCK_ADMIN, "rpc", false, &[]),
    spec(peer::OBJECT_SCOPE, "object-scope", false, &[]),
    spec(peer::STATE_READ, "state", true, &[]),
    spec(peer::STATE_WRITE, "state", false, &[]),
    spec(peer::CATALOG_CREATE, "catalog", false, &[]),
    spec(peer::CATALOG_DELETE, "catalog", false, &[]),
    spec(peer::COMPACT_VECTORS, "table", false, &[]),
    spec(peer::CONSENSUS, "rpc", false, &[]),
    spec(peer::PLATFORM_TABLE_READ, "platform-table", true, &[]),
    spec(peer::PLATFORM_TABLE_WRITE, "platform-table", false, &[]),
    spec(gamja::INSPECT_PLATFORM_TABLE, "platform-table", true, &[]),
];

/// Look up a canonical [`ActionSpec`] case-insensitively by full `"service:Action"` name.
pub fn lookup_action(action: &str) -> Option<&'static ActionSpec> {
    ACTION_CATALOG
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(action))
}

/// Returns `true` if `service` is one of [`KNOWN_SERVICES`] (ASCII case-insensitive).
pub fn is_known_service(service: &str) -> bool {
    KNOWN_SERVICES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(service))
}

/// Returns `true` when `action_pattern` is valid against [`ACTION_CATALOG`]:
/// exact actions must exist in [`ACTION_CATALOG`], and wildcard patterns (`*` / `?`) must
/// match `"*"` or `<known-service>:<pattern>` matching at least one catalog action.
pub fn is_valid_action_pattern(action_pattern: &str) -> bool {
    if action_pattern == "*" {
        return true;
    }
    if !action_pattern.contains(['*', '?']) {
        return lookup_action(action_pattern).is_some();
    }
    let Some((svc, _)) = action_pattern.split_once(':') else {
        return false;
    };
    if !svc.contains(['*', '?']) && !is_known_service(svc) {
        return false;
    }
    let lower_pat = action_pattern.to_ascii_lowercase();
    ACTION_CATALOG
        .iter()
        .any(|spec| model::pattern::glob_match(&lower_pat, &spec.name.to_ascii_lowercase()))
}

/// Returns `true` when `action` is classified as read-only in [`ACTION_CATALOG`].
pub fn is_read_only_action(action: &str) -> bool {
    lookup_action(action).is_some_and(|spec| spec.read_only)
}

/// Returns `true` when an S3/IAM action string is strictly read-only inspection.
///
/// Used by both `crates/auth` quarantine enforcement and `apps/gw-s3` SigV4 shield checks.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn action_catalog_has_unique_names_and_covers_all_18_services() {
        let mut seen = BTreeSet::new();
        for spec in ACTION_CATALOG {
            assert!(
                seen.insert(spec.name.to_ascii_lowercase()),
                "duplicate action in ACTION_CATALOG: {}",
                spec.name
            );
            assert!(lookup_action(spec.name).is_some());
            assert!(lookup_action(&spec.name.to_ascii_uppercase()).is_some());
        }
        for svc in [
            "s3",
            "sqs",
            "dynamodb",
            "vector",
            "sts",
            "iam",
            "registry",
            "webdav",
            "volumes",
            "tables-console",
            "devices",
            "nodes",
            "replication",
            "storage",
            "system",
            "cluster",
            "audit",
            "autopilot",
            "shield",
            "peer",
            "gamja",
        ] {
            let prefix = format!("{svc}:");
            assert!(
                ACTION_CATALOG
                    .iter()
                    .any(|spec| spec.name.starts_with(&prefix)),
                "missing actions for service {svc}"
            );
            assert!(is_valid_action_pattern(&format!("{svc}:*")));
        }
        assert!(is_valid_action_pattern("*"));
        assert!(is_valid_action_pattern("s3:Get*"));
        assert!(is_valid_action_pattern("S3:?etObject"));
        assert!(!is_valid_action_pattern("s3:BogusAction"));
        assert!(!is_valid_action_pattern("unknown:Action"));
        assert!(!is_valid_action_pattern("s3:Bogus*"));
    }

    #[test]
    fn read_only_s3_classification_matches_constant_table() {
        for &action in &[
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
        ] {
            assert!(is_read_only_s3_action(action), "{action} must be read-only");
            assert!(is_read_only_action(action), "{action} must be read-only");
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
}
