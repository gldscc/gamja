//! SQS ARN data upgrade registry and typed row transforms.
//! Old schema definitions exist only for recognition and checkpoint recovery.

use super::specs::{MigrationKind, is_plain_platform_schema, key_schema_is};
use contracts::{
    sqs::{RedriveAllowPolicy, RedrivePolicy, SqsError, canonical_queue_arn},
    table::{
        AttributeType, AttributeValue, EnsurePlatformTableSpec, Item, PlatformService, TableSchema,
        platform_specs::{
            SQS_MOVE_TASKS_TABLE, SQS_QUEUES_TABLE, sqs_move_tasks_spec, sqs_queues_spec,
        },
    },
};
use model::{Error, Result};

/// Previous target schema, used exclusively to finish checkpoints from older binaries.
pub(super) fn previous_sqs_spec(
    spec: &EnsurePlatformTableSpec,
) -> Option<(EnsurePlatformTableSpec, MigrationKind)> {
    let (canonical, kind, names) = match spec.name.as_str() {
        SQS_QUEUES_TABLE => (
            sqs_queues_spec(),
            MigrationKind::SqsQueuesV1ToV2,
            &["by_arn", "by_dlq_target"][..],
        ),
        SQS_MOVE_TASKS_TABLE => (
            sqs_move_tasks_spec(),
            MigrationKind::SqsMoveTasksV1ToV2,
            &["by_handle"][..],
        ),
        _ => return None,
    };
    if *spec != canonical {
        return None;
    }
    let mut previous = canonical;
    for (gsi, name) in previous.gsis.iter_mut().zip(names) {
        gsi.name = (*name).to_owned();
    }
    Some((previous, kind))
}

pub(super) fn detect_sqs_migration(
    existing: &TableSchema,
    spec: &EnsurePlatformTableSpec,
) -> Option<MigrationKind> {
    if !is_plain_platform_schema(existing, PlatformService::Sqs) {
        return None;
    }
    let canonical = match spec.name.as_str() {
        SQS_QUEUES_TABLE => sqs_queues_spec(),
        SQS_MOVE_TASKS_TABLE => sqs_move_tasks_spec(),
        _ => return None,
    };
    let (previous, _) = previous_sqs_spec(&canonical)?;
    let (new, v1) = if spec.name == SQS_QUEUES_TABLE {
        (
            MigrationKind::SqsQueuesCanonicalArn,
            key_schema_is(&existing.key_schema, "pk", AttributeType::String, None),
        )
    } else {
        (
            MigrationKind::SqsMoveTasksCanonicalArn,
            key_schema_is(
                &existing.key_schema,
                "source_arn",
                AttributeType::String,
                Some(("task_id", AttributeType::String)),
            ),
        )
    };
    if *spec == canonical && (v1 || previous.matches_existing(existing)) {
        Some(new)
    } else {
        None
    }
}

fn invalid_sqs_row(err: SqsError) -> Error {
    Error::Corruption(format!("invalid persisted SQS ARN configuration: {}", err.message).into())
}

fn canonicalize_attr(item: &mut Item, field: &str, required: bool) -> Result<()> {
    match item.get_mut(field) {
        Some(AttributeValue::S(value)) => {
            *value = canonical_queue_arn(value).map_err(invalid_sqs_row)?;
            Ok(())
        }
        None if !required => Ok(()),
        _ => Err(Error::Corruption(
            format!("invalid persisted SQS field {field}").into(),
        )),
    }
}

pub(super) fn canonicalize_queue(item: &mut Item) -> Result<()> {
    canonicalize_attr(item, "queue_arn", true)?;
    canonicalize_attr(item, "dlq_target_arn", false)?;
    if let Some(value) = item.get_mut("redrive_policy") {
        let AttributeValue::S(raw) = value else {
            return Err(Error::Corruption("invalid persisted RedrivePolicy".into()));
        };
        let policy = RedrivePolicy::parse_canonical(raw).map_err(invalid_sqs_row)?;
        *raw = policy.canonical_json().map_err(invalid_sqs_row)?;
        if let Some(target) = item.get("dlq_target_arn")
            && target != &AttributeValue::S(policy.dead_letter_target_arn.clone())
        {
            return Err(Error::Corruption("inconsistent SQS DLQ target".into()));
        }
        item.insert(
            "dlq_target_arn".into(),
            AttributeValue::S(policy.dead_letter_target_arn),
        );
    }
    if let Some(value) = item.get_mut("redrive_allow_policy") {
        let AttributeValue::S(raw) = value else {
            return Err(Error::Corruption(
                "invalid persisted RedriveAllowPolicy".into(),
            ));
        };
        let policy = RedriveAllowPolicy::parse_canonical(raw).map_err(invalid_sqs_row)?;
        *raw = policy.canonical_json().map_err(invalid_sqs_row)?;
    }
    Ok(())
}

pub(super) fn canonicalize_move_task(item: &mut Item, source: &str) -> Result<String> {
    let source = canonical_queue_arn(source).map_err(invalid_sqs_row)?;
    item.insert("source_arn".into(), AttributeValue::S(source.clone()));
    canonicalize_attr(item, "destination_arn", false)?;
    Ok(source)
}
