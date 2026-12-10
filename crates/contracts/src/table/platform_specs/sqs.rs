//! Canonical `_gamja.sqs.*` platform table names and specifications.

use super::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeySchema, PlatformService,
    Projection, key_attr, spec,
};

/// Canonical SQS queue catalog table name.
pub const SQS_QUEUES_TABLE: &str = "_gamja.sqs.queues";
/// Canonical SQS DLQ message move tasks table name.
pub const SQS_MOVE_TASKS_TABLE: &str = "_gamja.sqs.move_tasks";

/// Canonical SQS queue catalog table (`_gamja.sqs.queues`) keyed by `(namespace, queue_name)`
/// so `ListQueues` executes as a tenant-scoped `O(log N + K)` `QueryReq`.
pub fn sqs_queues_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Sqs,
        SQS_QUEUES_TABLE,
        ("namespace", AttributeType::String),
        Some(("queue_name", AttributeType::String)),
        vec![
            GlobalSecondaryIndex {
                name: "by_arn".to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr("queue_arn", AttributeType::String),
                    sort_key: None,
                },
                projection: Projection::All,
            },
            GlobalSecondaryIndex {
                name: "by_dlq_target".to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr("dlq_target_arn", AttributeType::String),
                    sort_key: Some(key_attr("pk", AttributeType::String)),
                },
                projection: Projection::All,
            },
        ],
        None,
    )
}

/// Canonical SQS DLQ message move tasks table (`_gamja.sqs.move_tasks`) keyed by
/// `(source_arn, task_handle)`.
pub fn sqs_move_tasks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Sqs,
        SQS_MOVE_TASKS_TABLE,
        ("source_arn", AttributeType::String),
        Some(("task_handle", AttributeType::String)),
        vec![GlobalSecondaryIndex {
            name: "by_handle".to_owned(),
            key_schema: KeySchema {
                partition_key: key_attr("task_handle", AttributeType::String),
                sort_key: None,
            },
            projection: Projection::All,
        }],
        None,
    )
}

/// Complete ordered set of `_gamja.sqs.*` platform table specifications.
pub fn sqs_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![sqs_queues_spec(), sqs_move_tasks_spec()]
}
