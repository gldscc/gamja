//! Queue & DLQ move-task record models, attribute parsing, and DynamoDB Item conversions.

use contracts::{
    sqs::{
        DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MESSAGE_RETENTION_SECS, DEFAULT_VISIBILITY_TIMEOUT_SECS,
        EXTENDED_MAX_MESSAGE_SIZE, MAX_DELAY_SECS, MAX_RECEIVE_COUNT, MAX_VISIBILITY_TIMEOUT_SECS,
        MAX_WAIT_TIME_SECS, MIN_MESSAGE_SIZE, MIN_RETENTION_SECS, MessageMoveTaskInfo, SqsError,
        SqsResult, canonical_queue_arn,
    },
    table::{AttributeValue, ConditionExpr, Item},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedrivePolicy {
    #[serde(rename = "deadLetterTargetArn")]
    pub dead_letter_target_arn: String,
    #[serde(rename = "maxReceiveCount")]
    pub max_receive_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedriveAllowPolicy {
    #[serde(rename = "redrivePermission")]
    pub redrive_permission: String,
    #[serde(rename = "sourceQueueArns", default)]
    pub source_queue_arns: Vec<String>,
}

/// Persisted SQS queue metadata in `_gamja.sqs.queues`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueRecord {
    pub pk: String,
    pub namespace: String,
    pub queue_name: String,
    pub queue_arn: String,
    pub queue_url: String,
    pub fifo: bool,
    pub content_based_dedup: bool,
    pub dedup_scope: String,
    pub fifo_throughput_limit: String,
    pub delay_seconds: u32,
    pub max_message_size: usize,
    pub message_retention_period: u32,
    pub receive_wait_time_seconds: u32,
    pub visibility_timeout: u32,
    pub policy: Option<String>,
    pub redrive_policy: Option<String>,
    pub dlq_target_arn: Option<String>,
    pub redrive_allow_policy: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub created_ts: u64,
    pub last_modified_ts: u64,
    pub last_purge_ms: u64,
    pub deleting: bool,
    pub generation: u64,
}

impl QueueRecord {
    pub fn parsed_redrive_policy(&self) -> Option<RedrivePolicy> {
        self.redrive_policy
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    }

    pub fn parsed_redrive_allow_policy(&self) -> Option<RedriveAllowPolicy> {
        self.redrive_allow_policy
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    }

    pub fn allows_redrive_from(&self, source_arn: &str) -> bool {
        let Some(allow) = self.parsed_redrive_allow_policy() else {
            return true;
        };
        match allow.redrive_permission.as_str() {
            "allowAll" => true,
            "denyAll" => false,
            "byQueue" => {
                let Ok(source) = canonical_queue_arn(source_arn) else {
                    return false;
                };
                allow
                    .source_queue_arns
                    .iter()
                    .any(|a| canonical_queue_arn(a).is_ok_and(|a| a == source))
            }
            _ => false,
        }
    }

    pub(crate) fn to_item(&self) -> Item {
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S(self.pk.clone()));
        item.insert(
            "namespace".into(),
            AttributeValue::S(self.namespace.clone()),
        );
        item.insert(
            "queue_name".into(),
            AttributeValue::S(self.queue_name.clone()),
        );
        item.insert(
            "queue_arn".into(),
            AttributeValue::S(self.queue_arn.clone()),
        );
        item.insert(
            "queue_url".into(),
            AttributeValue::S(self.queue_url.clone()),
        );
        item.insert("fifo".into(), AttributeValue::Bool(self.fifo));
        item.insert(
            "content_based_dedup".into(),
            AttributeValue::Bool(self.content_based_dedup),
        );
        item.insert(
            "dedup_scope".into(),
            AttributeValue::S(self.dedup_scope.clone()),
        );
        item.insert(
            "fifo_throughput_limit".into(),
            AttributeValue::S(self.fifo_throughput_limit.clone()),
        );
        item.insert(
            "delay_seconds".into(),
            AttributeValue::N(self.delay_seconds.to_string()),
        );
        item.insert(
            "max_message_size".into(),
            AttributeValue::N(self.max_message_size.to_string()),
        );
        item.insert(
            "message_retention_period".into(),
            AttributeValue::N(self.message_retention_period.to_string()),
        );
        item.insert(
            "receive_wait_time_seconds".into(),
            AttributeValue::N(self.receive_wait_time_seconds.to_string()),
        );
        item.insert(
            "visibility_timeout".into(),
            AttributeValue::N(self.visibility_timeout.to_string()),
        );
        if let Some(ref p) = self.policy {
            item.insert("policy".into(), AttributeValue::S(p.clone()));
        }
        if let Some(ref rp) = self.redrive_policy {
            item.insert("redrive_policy".into(), AttributeValue::S(rp.clone()));
        }
        if let Some(ref dlq) = self.dlq_target_arn {
            item.insert("dlq_target_arn".into(), AttributeValue::S(dlq.clone()));
        }
        if let Some(ref rap) = self.redrive_allow_policy {
            item.insert(
                "redrive_allow_policy".into(),
                AttributeValue::S(rap.clone()),
            );
        }
        let tags_json = serde_json::to_string(&self.tags).unwrap_or_else(|_| "{}".to_owned());
        item.insert("tags_json".into(), AttributeValue::S(tags_json));
        item.insert(
            "created_ts".into(),
            AttributeValue::N(self.created_ts.to_string()),
        );
        item.insert(
            "last_modified_ts".into(),
            AttributeValue::N(self.last_modified_ts.to_string()),
        );
        item.insert(
            "last_purge_ms".into(),
            AttributeValue::N(self.last_purge_ms.to_string()),
        );
        item.insert("deleting".into(), AttributeValue::Bool(self.deleting));
        item.insert(
            "generation".into(),
            AttributeValue::N(self.generation.to_string()),
        );
        item
    }

    pub(crate) fn from_item(item: &Item) -> SqsResult<Self> {
        let tags: BTreeMap<String, String> = attr_opt_str(item, "tags_json")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Ok(Self {
            pk: attr_str(item, "pk")?,
            namespace: attr_str(item, "namespace")?,
            queue_name: attr_str(item, "queue_name")?,
            queue_arn: attr_str(item, "queue_arn")?,
            queue_url: attr_str(item, "queue_url")?,
            fifo: attr_bool(item, "fifo", false),
            content_based_dedup: attr_bool(item, "content_based_dedup", false),
            dedup_scope: attr_opt_str(item, "dedup_scope").unwrap_or_else(|| "queue".to_owned()),
            fifo_throughput_limit: attr_opt_str(item, "fifo_throughput_limit")
                .unwrap_or_else(|| "perQueue".to_owned()),
            delay_seconds: attr_u64(item, "delay_seconds", 0) as u32,
            max_message_size: attr_u64(item, "max_message_size", DEFAULT_MAX_MESSAGE_SIZE as u64)
                as usize,
            message_retention_period: attr_u64(
                item,
                "message_retention_period",
                DEFAULT_MESSAGE_RETENTION_SECS as u64,
            ) as u32,
            receive_wait_time_seconds: attr_u64(item, "receive_wait_time_seconds", 0) as u32,
            visibility_timeout: attr_u64(
                item,
                "visibility_timeout",
                DEFAULT_VISIBILITY_TIMEOUT_SECS as u64,
            ) as u32,
            policy: attr_opt_str(item, "policy"),
            redrive_policy: attr_opt_str(item, "redrive_policy"),
            dlq_target_arn: attr_opt_str(item, "dlq_target_arn"),
            redrive_allow_policy: attr_opt_str(item, "redrive_allow_policy"),
            tags,
            created_ts: attr_u64(item, "created_ts", 0),
            last_modified_ts: attr_u64(item, "last_modified_ts", 0),
            last_purge_ms: attr_u64(item, "last_purge_ms", 0),
            deleting: attr_bool(item, "deleting", false),
            generation: attr_u64(item, "generation", 0),
        })
    }
}

pub(crate) fn queue_not_exists_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(pk)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(crate) fn queue_exists_generation_condition(generation: u64) -> ConditionExpr {
    let expression = if generation == 0 {
        "attribute_exists(pk) AND (attribute_not_exists(generation) OR generation = :gen)"
    } else {
        "attribute_exists(pk) AND generation = :gen"
    };
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":gen".to_owned(),
            AttributeValue::N(generation.to_string()),
        )]),
    }
}

pub(crate) fn active_queue_condition(generation: u64) -> ConditionExpr {
    let expression = if generation == 0 {
        "attribute_exists(pk) AND (attribute_not_exists(deleting) OR deleting = :false) AND (attribute_not_exists(generation) OR generation = :gen)"
    } else {
        "attribute_exists(pk) AND (attribute_not_exists(deleting) OR deleting = :false) AND generation = :gen"
    };
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([
            (":false".to_owned(), AttributeValue::Bool(false)),
            (":gen".to_owned(), AttributeValue::N(generation.to_string())),
        ]),
    }
}

pub(crate) fn deleting_queue_condition(generation: u64) -> ConditionExpr {
    let expression = if generation == 0 {
        "deleting = :true AND (attribute_not_exists(generation) OR generation = :gen)"
    } else {
        "deleting = :true AND generation = :gen"
    };
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([
            (":true".to_owned(), AttributeValue::Bool(true)),
            (":gen".to_owned(), AttributeValue::N(generation.to_string())),
        ]),
    }
}

pub(crate) fn move_task_from_item(item: &Item) -> SqsResult<MessageMoveTaskInfo> {
    Ok(MessageMoveTaskInfo {
        task_handle: attr_opt_str(item, "task_handle"),
        status: attr_str(item, "status")?,
        source_arn: attr_str(item, "source_arn")?,
        destination_arn: attr_opt_str(item, "destination_arn"),
        max_number_of_messages_per_second: item.get("max_per_sec").and_then(|v| match v {
            AttributeValue::N(n) => n.parse().ok(),
            _ => None,
        }),
        approximate_number_of_messages_moved: attr_u64(item, "approx_moved", 0),
        approximate_number_of_messages_to_move: item.get("approx_to_move").and_then(|v| match v {
            AttributeValue::N(n) => n.parse().ok(),
            _ => None,
        }),
        failure_reason: attr_opt_str(item, "failure_reason"),
        started_timestamp: attr_u64(item, "started_ts", 0),
    })
}

pub(crate) fn apply_attributes(
    rec: &mut QueueRecord,
    attrs: &BTreeMap<String, String>,
    is_create: bool,
) -> SqsResult<()> {
    for (k, v) in attrs {
        match k.as_str() {
            "DelaySeconds" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid DelaySeconds"))?;
                if n > MAX_DELAY_SECS {
                    return Err(SqsError::invalid_attr_val("DelaySeconds must be 0..=900"));
                }
                rec.delay_seconds = n;
            }
            "MaximumMessageSize" => {
                let n: usize = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid MaximumMessageSize"))?;
                if !(MIN_MESSAGE_SIZE..=EXTENDED_MAX_MESSAGE_SIZE).contains(&n) {
                    return Err(SqsError::invalid_attr_val(
                        "MaximumMessageSize out of range",
                    ));
                }
                rec.max_message_size = n;
            }
            "MessageRetentionPeriod" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid MessageRetentionPeriod"))?;
                if !(MIN_RETENTION_SECS..=contracts::sqs::validation::MAX_RETENTION_SECS)
                    .contains(&n)
                {
                    return Err(SqsError::invalid_attr_val(
                        "MessageRetentionPeriod must be 60..=1209600",
                    ));
                }
                rec.message_retention_period = n;
            }
            "ReceiveMessageWaitTimeSeconds" => {
                let n: u32 = v.parse().map_err(|_| {
                    SqsError::invalid_attr_val("Invalid ReceiveMessageWaitTimeSeconds")
                })?;
                if n > MAX_WAIT_TIME_SECS {
                    return Err(SqsError::invalid_attr_val(
                        "ReceiveMessageWaitTimeSeconds must be 0..=20",
                    ));
                }
                rec.receive_wait_time_seconds = n;
            }
            "VisibilityTimeout" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid VisibilityTimeout"))?;
                if n > MAX_VISIBILITY_TIMEOUT_SECS {
                    return Err(SqsError::invalid_attr_val(
                        "VisibilityTimeout must be 0..=43200",
                    ));
                }
                rec.visibility_timeout = n;
            }
            "Policy" => {
                if v.trim().is_empty() {
                    rec.policy = None;
                } else {
                    let _: Value = serde_json::from_str(v)
                        .map_err(|_| SqsError::invalid_attr_val("Invalid Policy JSON"))?;
                    rec.policy = Some(v.clone());
                }
            }
            "RedrivePolicy" => {
                if v.trim().is_empty() {
                    rec.redrive_policy = None;
                    rec.dlq_target_arn = None;
                } else {
                    let rp: RedrivePolicy = serde_json::from_str(v)
                        .map_err(|_| SqsError::invalid_attr_val("Invalid RedrivePolicy JSON"))?;
                    if rp.max_receive_count == 0 || rp.max_receive_count > MAX_RECEIVE_COUNT {
                        return Err(SqsError::invalid_attr_val(
                            "maxReceiveCount must be 1..=1000",
                        ));
                    }
                    rec.dlq_target_arn = Some(canonical_queue_arn(&rp.dead_letter_target_arn)?);
                    rec.redrive_policy = Some(v.clone());
                }
            }
            "RedriveAllowPolicy" => {
                if v.trim().is_empty() {
                    rec.redrive_allow_policy = None;
                } else {
                    let rap: RedriveAllowPolicy = serde_json::from_str(v).map_err(|_| {
                        SqsError::invalid_attr_val("Invalid RedriveAllowPolicy JSON")
                    })?;
                    if !matches!(
                        rap.redrive_permission.as_str(),
                        "allowAll" | "denyAll" | "byQueue"
                    ) {
                        return Err(SqsError::invalid_attr_val(
                            "redrivePermission must be allowAll, denyAll, or byQueue",
                        ));
                    }
                    for source in &rap.source_queue_arns {
                        canonical_queue_arn(source)?;
                    }
                    rec.redrive_allow_policy = Some(v.clone());
                }
            }
            "FifoQueue" => {
                let b = parse_bool_attr(v, "FifoQueue")?;
                if !is_create && b != rec.fifo {
                    return Err(SqsError::invalid_attr_name("Cannot change FifoQueue"));
                }
                rec.fifo = b;
            }
            "ContentBasedDeduplication" => {
                let b = parse_bool_attr(v, "ContentBasedDeduplication")?;
                if !rec.fifo && b {
                    return Err(SqsError::invalid_attr_name(
                        "ContentBasedDeduplication requires a FIFO queue",
                    ));
                }
                rec.content_based_dedup = b;
            }
            "DeduplicationScope" => {
                if !matches!(v.as_str(), "messageGroup" | "queue") {
                    return Err(SqsError::invalid_attr_val(
                        "DeduplicationScope must be messageGroup or queue",
                    ));
                }
                rec.dedup_scope = v.clone();
            }
            "FifoThroughputLimit" => {
                if !matches!(v.as_str(), "perMessageGroupId" | "perQueue") {
                    return Err(SqsError::invalid_attr_val(
                        "FifoThroughputLimit must be perMessageGroupId or perQueue",
                    ));
                }
                rec.fifo_throughput_limit = v.clone();
            }
            "SqsManagedSseEnabled" | "KmsMasterKeyId" | "KmsDataKeyReusePeriodSeconds" => {}
            other => {
                return Err(SqsError::invalid_attr_name(format!(
                    "Unknown attribute {other}"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn attributes_match_existing(
    existing: &QueueRecord,
    requested: &BTreeMap<String, String>,
    fifo: bool,
) -> bool {
    if existing.fifo != fifo {
        return false;
    }
    let mut clone = existing.clone();
    if apply_attributes(&mut clone, requested, true).is_err() {
        return false;
    }
    clone.delay_seconds == existing.delay_seconds
        && clone.max_message_size == existing.max_message_size
        && clone.message_retention_period == existing.message_retention_period
        && clone.receive_wait_time_seconds == existing.receive_wait_time_seconds
        && clone.visibility_timeout == existing.visibility_timeout
        && clone.content_based_dedup == existing.content_based_dedup
        && clone.dedup_scope == existing.dedup_scope
        && clone.fifo_throughput_limit == existing.fifo_throughput_limit
        && clone.policy == existing.policy
        && clone.redrive_policy == existing.redrive_policy
        && clone.redrive_allow_policy == existing.redrive_allow_policy
}

fn parse_bool_attr(v: &str, name: &str) -> SqsResult<bool> {
    if v.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if v.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(SqsError::invalid_attr_val(format!(
            "{name} must be true or false"
        )))
    }
}

pub(crate) fn attr_str(item: &Item, k: &str) -> SqsResult<String> {
    match item.get(k) {
        Some(AttributeValue::S(s)) => Ok(s.clone()),
        _ => Err(SqsError::internal(format!("missing string attr {k}"))),
    }
}

fn attr_opt_str(item: &Item, k: &str) -> Option<String> {
    match item.get(k) {
        Some(AttributeValue::S(s)) => Some(s.clone()),
        _ => None,
    }
}

fn attr_u64(item: &Item, k: &str, default: u64) -> u64 {
    match item.get(k) {
        Some(AttributeValue::N(n)) => n.parse().unwrap_or(default),
        _ => default,
    }
}

fn attr_bool(item: &Item, k: &str, default: bool) -> bool {
    match item.get(k) {
        Some(AttributeValue::Bool(b)) => *b,
        _ => default,
    }
}
