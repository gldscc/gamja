//! Single-action key extraction, precondition checks, and projection application for 2PC and
//! single-node `TransactWriteItems`.

use crate::{
    engine::{
        cdc_gate::CdcEmission,
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_tx, load_row_tx_with_limit,
            validate_key_against_schema, validate_platform_key_not_reserved,
        },
        write_tx::TableWriteTx,
    },
    expr::{CompiledCondition, CompiledUpdate},
};
use contracts::table::{
    ConditionCheck, Item, PartitionId, ReturnValues, TableConflict, TableKey, TableSchema,
    TransactWriteAction,
};
use model::{Error, Result};
use std::borrow::Cow;

pub(super) fn extract_action_key<'a>(
    action: &'a TransactWriteAction,
    schema: &TableSchema,
) -> Result<Cow<'a, TableKey>> {
    match action {
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => {
            validate_key_against_schema(key, &schema.key_schema)?;
            Ok(Cow::Borrowed(key))
        }
        TransactWriteAction::Put { item, .. } => {
            Ok(Cow::Owned(TableKey::from_item(item, &schema.key_schema)?))
        }
    }
}

pub(super) fn validate_action_preconditions(
    action: &TransactWriteAction,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
) -> Result<()> {
    let max_item_bytes = schema.max_item_bytes();
    match action {
        TransactWriteAction::ConditionCheck { condition, .. } => {
            if !CompiledCondition::compile_with_limit(condition, max_item_bytes)?
                .eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxConditionCheck).into());
            }
        }
        TransactWriteAction::Put {
            item, condition, ..
        } => {
            validate_platform_key_not_reserved(schema, key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxPut).into());
            }
            for vidx in &schema.vector_indexes {
                if let Some(val) = item.get(&vidx.vector_attr) {
                    match val {
                        contracts::table::AttributeValue::V(v)
                            if v.len() == vidx.dimension as usize => {}
                        _ => {
                            return Err(Error::InvalidArgument(
                                "vector attribute invalid or dimension mismatch".into(),
                            ));
                        }
                    }
                }
            }
        }
        TransactWriteAction::Update {
            update, condition, ..
        } => {
            validate_platform_key_not_reserved(schema, key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxUpdate).into());
            }
            let _ = CompiledUpdate::compile_with_limit(update, max_item_bytes)?.apply_with_limit(
                old_item,
                key,
                &schema.key_schema,
                ReturnValues::None,
                max_item_bytes,
            )?;
        }
        TransactWriteAction::Delete { condition, .. } => {
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?.eval_opt(old_item)?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxDelete).into());
            }
        }
    }
    Ok(())
}

pub(super) fn apply_transact_action_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    partition_id: PartitionId,
    action: &TransactWriteAction,
    now_ms: u64,
) -> Result<()> {
    let max_item_bytes = schema.max_item_bytes();
    let key = extract_action_key(action, schema)?;
    enforce_split_range_tx(tx, schema.id, &key.pk)?;
    let existing = load_row_tx_with_limit(tx, schema.id, &key, max_item_bytes)?;
    let (old_item, old_bytes) = match existing {
        Some((doc, len)) => (Some(doc), len),
        None => (None, 0),
    };
    match action {
        TransactWriteAction::ConditionCheck { condition, .. } => {
            if !CompiledCondition::compile_with_limit(condition, max_item_bytes)?
                .eval_opt(old_item.as_ref())?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxConditionCheck).into());
            }
            Ok(())
        }
        TransactWriteAction::Put {
            item, condition, ..
        } => {
            validate_platform_key_not_reserved(schema, &key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?
                    .eval_opt(old_item.as_ref())?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxPut).into());
            }
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id,
                    key: &key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(item),
                    preencoded_raw: None,
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::DemandGated,
                },
            )
        }
        TransactWriteAction::Update {
            update, condition, ..
        } => {
            validate_platform_key_not_reserved(schema, &key)?;
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?
                    .eval_opt(old_item.as_ref())?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxUpdate).into());
            }
            let (new_item, _) = CompiledUpdate::compile_with_limit(update, max_item_bytes)?
                .apply_with_limit(
                    old_item.as_ref(),
                    &key,
                    &schema.key_schema,
                    ReturnValues::None,
                    max_item_bytes,
                )?;
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id,
                    key: &key,
                    old_item: old_item.as_ref(),
                    old_logical_bytes: old_bytes,
                    new_item: Some(&new_item),
                    preencoded_raw: None,
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::DemandGated,
                },
            )
        }
        TransactWriteAction::Delete { condition, .. } => {
            if let Some(c) = condition
                && !CompiledCondition::compile_with_limit(c, max_item_bytes)?
                    .eval_opt(old_item.as_ref())?
            {
                return Err(TableConflict::Condition(ConditionCheck::TxDelete).into());
            }
            if old_item.is_some() {
                apply_item_transition(
                    tx,
                    ItemTransition {
                        schema,
                        partition_id,
                        key: &key,
                        old_item: old_item.as_ref(),
                        old_logical_bytes: old_bytes,
                        new_item: None,
                        preencoded_raw: None,
                        timestamp_ms: now_ms,
                        cdc: CdcEmission::DemandGated,
                    },
                )?;
            }
            Ok(())
        }
    }
}
