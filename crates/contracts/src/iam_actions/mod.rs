//! Canonical IAM action constants, typed `ActionSpec` catalog, and classification helpers (SSOT).
//!
//! All S3, STS, DynamoDB, Vector, IAM, Registry, WebDAV, control-plane, and internal peer
//! authorization checks reference this catalog rather than duplicating raw action literals.

mod defs;
pub use defs::{
    dynamodb, gamja, gamjavector, iam, kms, lambda, peer, pki, rds_data, rds_db, s3,
    secretsmanager, sqs, ssh, sts, vector,
};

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
    "secretsmanager",
    "kms",
    "pki",
    "ssh",
    "rds-db",
    "rds-data",
    "lambda",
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
    // lambda
    spec(lambda::CREATE_FUNCTION, "function", false, TAG_REQ_KEYS),
    spec(lambda::GET_FUNCTION, "function", true, &[]),
    spec(lambda::GET_FUNCTION_CONFIGURATION, "function", true, &[]),
    spec(lambda::LIST_FUNCTIONS, "account", true, &[]),
    spec(lambda::UPDATE_FUNCTION_CODE, "function", false, &[]),
    spec(
        lambda::UPDATE_FUNCTION_CONFIGURATION,
        "function",
        false,
        &[],
    ),
    spec(lambda::DELETE_FUNCTION, "function", false, &[]),
    spec(lambda::INVOKE_FUNCTION, "function", false, &[]),
    spec(lambda::PUBLISH_VERSION, "function", false, &[]),
    spec(lambda::LIST_VERSIONS_BY_FUNCTION, "function", true, &[]),
    spec(lambda::CREATE_ALIAS, "function", false, &[]),
    spec(lambda::GET_ALIAS, "function", true, &[]),
    spec(lambda::LIST_ALIASES, "function", true, &[]),
    spec(lambda::UPDATE_ALIAS, "function", false, &[]),
    spec(lambda::DELETE_ALIAS, "function", false, &[]),
    spec(lambda::TAG_RESOURCE, "function", false, TAG_REQ_KEYS),
    spec(lambda::UNTAG_RESOURCE, "function", false, TAG_REQ_KEYS),
    spec(lambda::LIST_TAGS, "function", true, &[]),
    spec(
        lambda::PUT_FUNCTION_EVENT_INVOKE_CONFIG,
        "function",
        false,
        &[],
    ),
    spec(
        lambda::GET_FUNCTION_EVENT_INVOKE_CONFIG,
        "function",
        true,
        &[],
    ),
    spec(
        lambda::UPDATE_FUNCTION_EVENT_INVOKE_CONFIG,
        "function",
        false,
        &[],
    ),
    spec(
        lambda::DELETE_FUNCTION_EVENT_INVOKE_CONFIG,
        "function",
        false,
        &[],
    ),
    spec(
        lambda::LIST_FUNCTION_EVENT_INVOKE_CONFIGS,
        "function",
        true,
        &[],
    ),
    spec(lambda::CREATE_EVENT_SOURCE_MAPPING, "function", false, &[]),
    spec(lambda::GET_EVENT_SOURCE_MAPPING, "esm", true, &[]),
    spec(lambda::UPDATE_EVENT_SOURCE_MAPPING, "esm", false, &[]),
    spec(lambda::DELETE_EVENT_SOURCE_MAPPING, "esm", false, &[]),
    spec(lambda::LIST_EVENT_SOURCE_MAPPINGS, "esm", true, &[]),
    spec(lambda::ADD_PERMISSION, "function", false, &[]),
    spec(lambda::REMOVE_PERMISSION, "function", false, &[]),
    spec(lambda::GET_POLICY, "function", true, &[]),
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
    spec(sts::SET_SOURCE_IDENTITY, "role", false, STS_ASSUME_KEYS),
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
    spec(
        "iam:PassRole",
        "role",
        false,
        &["gamja:target_role_name", "iam:PassedToService"],
    ),
    spec("iam:CreateServiceAccount", "service-account", false, &[]),
    spec("iam:GetServiceAccount", "service-account", true, &[]),
    spec("iam:ListServiceAccounts", "namespace", true, &[]),
    spec("iam:DeleteServiceAccount", "service-account", false, &[]),
    spec("iam:RotateServiceAccount", "service-account", false, &[]),
    spec("iam:CreateAccessKey", "static-key", false, &[]),
    spec("iam:ListAccessKeys", "account", true, &[]),
    spec("iam:DeleteAccessKey", "static-key", false, &[]),
    spec(iam::CREATE_USER, "idp", false, &[]),
    spec(iam::CREATE_GROUP, "idp", false, &[]),
    spec(iam::ADD_USER_TO_GROUP, "idp", false, &[]),
    spec(iam::CREATE_OAUTH_CLIENT, "idp", false, &[]),
    spec(iam::MANAGE_EMAIL_SETTINGS, "idp", false, &[]),
    spec(iam::SIMULATE_PRINCIPAL_POLICY, "role", true, &[]),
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
    spec(peer::CATALOG_CREATE, "catalog", false, &[]),
    spec(peer::CATALOG_DELETE, "catalog", false, &[]),
    spec(peer::COMPACT_VECTORS, "table", false, &[]),
    spec(peer::CONSENSUS, "rpc", false, &[]),
    spec(peer::PLATFORM_TABLE_READ, "platform-table", true, &[]),
    spec(peer::PLATFORM_TABLE_WRITE, "platform-table", false, &[]),
    spec(gamja::INSPECT_PLATFORM_TABLE, "platform-table", true, &[]),
    // secretsmanager
    spec(secretsmanager::CREATE_SECRET, "secret", false, TAG_REQ_KEYS),
    spec(secretsmanager::PUT_SECRET_VALUE, "secret", false, &[]),
    spec(secretsmanager::GET_SECRET_VALUE, "secret", true, &[]),
    spec(secretsmanager::UPDATE_SECRET, "secret", false, &[]),
    spec(secretsmanager::DELETE_SECRET, "secret", false, &[]),
    spec(secretsmanager::RESTORE_SECRET, "secret", false, &[]),
    spec(secretsmanager::DESCRIBE_SECRET, "secret", true, &[]),
    spec(secretsmanager::LIST_SECRETS, "account", true, &[]),
    spec(secretsmanager::LIST_SECRET_VERSION_IDS, "secret", true, &[]),
    spec(
        secretsmanager::UPDATE_SECRET_VERSION_STAGE,
        "secret",
        false,
        &[],
    ),
    spec(secretsmanager::TAG_RESOURCE, "secret", false, TAG_REQ_KEYS),
    spec(
        secretsmanager::UNTAG_RESOURCE,
        "secret",
        false,
        TAG_REQ_KEYS,
    ),
    spec(secretsmanager::GET_RANDOM_PASSWORD, "account", true, &[]),
    // kms
    spec(kms::CREATE_KEY, "key", false, TAG_REQ_KEYS),
    spec(kms::CREATE_ALIAS, "alias", false, &[]),
    spec(kms::UPDATE_ALIAS, "alias", false, &[]),
    spec(kms::DELETE_ALIAS, "alias", false, &[]),
    spec(kms::LIST_ALIASES, "account", true, &[]),
    spec(kms::DESCRIBE_KEY, "key", true, &[]),
    spec(kms::LIST_KEYS, "account", true, &[]),
    spec(kms::ENCRYPT, "key", false, &[]),
    spec(kms::DECRYPT, "key", true, &[]),
    spec(kms::GENERATE_DATA_KEY, "key", false, &[]),
    spec(kms::GENERATE_DATA_KEY_WITHOUT_PLAINTEXT, "key", false, &[]),
    spec(kms::RE_ENCRYPT_FROM, "key", false, &[]),
    spec(kms::RE_ENCRYPT_TO, "key", false, &[]),
    spec(kms::SIGN, "key", false, &[]),
    spec(kms::VERIFY, "key", true, &[]),
    spec(kms::GET_PUBLIC_KEY, "key", true, &[]),
    spec(kms::ENABLE_KEY_ROTATION, "key", false, &[]),
    spec(kms::GET_KEY_ROTATION_STATUS, "key", true, &[]),
    spec(kms::TAG_RESOURCE, "key", false, TAG_REQ_KEYS),
    spec(kms::UNTAG_RESOURCE, "key", false, TAG_REQ_KEYS),
    // pki & ssh
    spec(pki::ISSUE_CERTIFICATE, "role", false, &[]),
    spec(ssh::SIGN_KEY, "role", false, &[]),
    // rds-db & rds-data
    spec(rds_db::CONNECT, "dbuser", false, &[]),
    spec(rds_data::EXECUTE_STATEMENT, "cluster", false, &[]),
    spec(rds_data::BATCH_EXECUTE_STATEMENT, "cluster", false, &[]),
    spec(rds_data::BEGIN_TRANSACTION, "cluster", false, &[]),
    spec(rds_data::COMMIT_TRANSACTION, "cluster", false, &[]),
    spec(rds_data::ROLLBACK_TRANSACTION, "cluster", false, &[]),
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
            "lambda",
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
            "rds-db",
            "rds-data",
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
        for action in [
            lambda::CREATE_EVENT_SOURCE_MAPPING,
            lambda::GET_EVENT_SOURCE_MAPPING,
            lambda::UPDATE_EVENT_SOURCE_MAPPING,
            lambda::DELETE_EVENT_SOURCE_MAPPING,
            lambda::LIST_EVENT_SOURCE_MAPPINGS,
        ] {
            assert!(lookup_action(action).is_some(), "missing {action}");
            assert!(is_valid_action_pattern(action), "invalid {action}");
        }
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
