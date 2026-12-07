//! SQS queue name, ARN, URL, attribute validation, and `_gamja.sqs.*` table schemas.

use super::error::{SqsError, SqsErrorCode, SqsResult};
use crate::{
    authz::arn::normalize_account_to_namespace,
    table::{
        AttributeType, EnsurePlatformTableSpec, EnsurePlatformTablesRequest, GlobalSecondaryIndex,
        KeyAttribute, KeySchema, PlatformService, Projection,
    },
};

pub const SQS_QUEUES_TABLE: &str = "_gamja.sqs.queues";
pub const SQS_MOVE_TASKS_TABLE: &str = "_gamja.sqs.move_tasks";

pub const MAX_QUEUE_NAME_LEN: usize = 80;
pub const MAX_DELAY_SECS: u32 = 900;
pub const MAX_VISIBILITY_TIMEOUT_SECS: u32 = 43_200;
pub const DEFAULT_VISIBILITY_TIMEOUT_SECS: u32 = 30;
pub const MIN_MESSAGE_SIZE: usize = 1024;
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 262_144;
pub const EXTENDED_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
pub const MIN_RETENTION_SECS: u32 = 60;
pub const MAX_RETENTION_SECS: u32 = 1_209_600;
pub const DEFAULT_MESSAGE_RETENTION_SECS: u32 = 345_600;
pub const MAX_WAIT_TIME_SECS: u32 = 20;
pub const MAX_BATCH_ENTRIES: usize = 10;
pub const MAX_RECEIVE_COUNT: u32 = 1000;
pub const MAX_TAGS_PER_QUEUE: usize = 50;
pub const MAX_MESSAGE_ATTRIBUTES: usize = 10;
pub const MAX_BATCH_ENTRY_ID_LEN: usize = 80;

/// Validate AWS SQS queue name (`1..=80` `[A-Za-z0-9_-]`, plus `.fifo` suffix if FIFO).
pub fn validate_queue_name(name: &str, is_fifo: bool) -> SqsResult<()> {
    if name.is_empty() || name.len() > MAX_QUEUE_NAME_LEN {
        return Err(SqsError::invalid_param(
            "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
        ));
    }
    let stem = if let Some(s) = name.strip_suffix(".fifo") {
        if !is_fifo {
            return Err(SqsError::invalid_param(
                "Queue name cannot end in .fifo unless FifoQueue=true",
            ));
        }
        if s.is_empty() {
            return Err(SqsError::invalid_param(
                "FIFO queue name prefix cannot be empty",
            ));
        }
        s
    } else {
        if is_fifo {
            return Err(SqsError::invalid_param(
                "The name of a FIFO queue can only include alphanumeric characters, hyphens, or underscores, must end with .fifo suffix and be 1 to 80 in length.",
            ));
        }
        name
    };
    if !stem
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SqsError::invalid_param(
            "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
        ));
    }
    Ok(())
}

/// Validate a batch entry ID (`1..=80` `[A-Za-z0-9_-]`).
pub fn validate_batch_entry_id(id: &str) -> SqsResult<()> {
    if id.is_empty()
        || id.len() > MAX_BATCH_ENTRY_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SqsError::new(
            SqsErrorCode::InvalidBatchEntryId,
            "A batch entry id can only contain alphanumeric characters, hyphens and underscores. It can be at most 80 letters long.",
        ));
    }
    Ok(())
}

/// Format canonical SQS queue ARN: `arn:aws:sqs:<region>:<ns>:<queue_name>`.
pub fn format_queue_arn(region: &str, namespace: &str, queue_name: &str) -> String {
    format!("arn:aws:sqs:{region}:{namespace}:{queue_name}")
}

/// Parse an SQS queue ARN (`arn:{aws,gamja}:sqs:<region>:<ns>:<queue_name>`) into `(region, namespace, queue_name)`.
pub fn parse_queue_arn(arn: &str) -> SqsResult<(String, String, String)> {
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(part), Some("sqs"), Some(region), Some(account), Some(queue)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SqsError::invalid_param("Invalid SQS queue ARN"));
    };
    if !matches!(part, "aws" | "gamja")
        || region.is_empty()
        || account.is_empty()
        || queue.is_empty()
    {
        return Err(SqsError::invalid_param("Invalid SQS queue ARN"));
    }
    let ns = normalize_account_to_namespace(account).to_owned();
    let is_fifo = queue.ends_with(".fifo");
    validate_queue_name(queue, is_fifo)?;
    Ok((region.to_owned(), ns, queue.to_owned()))
}

/// Parse a `QueueUrl` (`http(s)://host/<account_or_ns>/<queue>`, `/<ns>/<queue>`, `<ns>/<queue>`, or `<queue>`)
/// into `(namespace, queue_name)`.
pub fn parse_queue_url_parts(queue_url: &str, default_ns: &str) -> SqsResult<(String, String)> {
    let trimmed = queue_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SqsError::missing_param("QueueUrl is required"));
    }
    let path = if let Some(after_scheme) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        after_scheme
            .split_once('/')
            .map(|(_, p)| p)
            .ok_or_else(SqsError::non_existent_queue)?
    } else {
        trimmed.trim_start_matches('/')
    };
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (ns_raw, queue_name) = match segments.as_slice() {
        [q] => (default_ns, *q),
        [ns, q] => (*ns, *q),
        [.., ns, q] => (*ns, *q),
        [] => return Err(SqsError::non_existent_queue()),
    };
    let ns = normalize_account_to_namespace(ns_raw).to_owned();
    let is_fifo = queue_name.ends_with(".fifo");
    validate_queue_name(queue_name, is_fifo)?;
    Ok((ns, queue_name.to_owned()))
}

/// Canonical `EnsurePlatformTablesRequest` for `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`.
pub fn platform_table_specs() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: vec![
            EnsurePlatformTableSpec {
                name: SQS_QUEUES_TABLE.to_owned(),
                service: PlatformService::Sqs,
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: vec![
                    GlobalSecondaryIndex {
                        name: "by_arn".to_owned(),
                        key_schema: KeySchema {
                            partition_key: KeyAttribute {
                                name: "queue_arn".to_owned(),
                                kind: AttributeType::String,
                            },
                            sort_key: None,
                        },
                        projection: Projection::All,
                    },
                    GlobalSecondaryIndex {
                        name: "by_dlq_target".to_owned(),
                        key_schema: KeySchema {
                            partition_key: KeyAttribute {
                                name: "dlq_target_arn".to_owned(),
                                kind: AttributeType::String,
                            },
                            sort_key: Some(KeyAttribute {
                                name: "pk".to_owned(),
                                kind: AttributeType::String,
                            }),
                        },
                        projection: Projection::All,
                    },
                ],
                ttl: None,
            },
            EnsurePlatformTableSpec {
                name: SQS_MOVE_TASKS_TABLE.to_owned(),
                service: PlatformService::Sqs,
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "source_arn".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "task_id".to_owned(),
                        kind: AttributeType::String,
                    }),
                },
                lsis: Vec::new(),
                gsis: vec![GlobalSecondaryIndex {
                    name: "by_handle".to_owned(),
                    key_schema: KeySchema {
                        partition_key: KeyAttribute {
                            name: "task_handle".to_owned(),
                            kind: AttributeType::String,
                        },
                        sort_key: None,
                    },
                    projection: Projection::All,
                }],
                ttl: None,
            },
        ],
    }
}
