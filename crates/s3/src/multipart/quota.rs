use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, ConditionExpr, KeyCondition, MAX_QUERY_LIMIT, QueryReq, TransactWriteAction,
    UpdateExpr,
};
use s3s::S3Result;

use super::{records::*, *};

pub(super) fn update(
    state: &crate::server::State,
    slots: i128,
    bytes: i128,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    let max_slots = state.config.multipart.max_multipart_uploads as i128;
    let max_bytes = state.config.limits.max_spool_bytes as i128;
    if (slots > 0 && slots > max_slots) || (bytes > 0 && bytes > max_bytes) {
        return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
    }
    if slots == 0 && bytes == 0 {
        return transact(state, extra).map_err(error);
    }

    let mut add_parts = Vec::new();
    let mut update_vals = BTreeMap::new();
    let mut cond_parts = Vec::new();
    let mut cond_vals = BTreeMap::new();

    if slots != 0 {
        add_parts.push("slots :ds");
        update_vals.insert(":ds".to_owned(), AttributeValue::N(slots.to_string()));
        if slots > 0 {
            let max_pre = max_slots - slots;
            cond_parts.push("(attribute_not_exists(slots) OR slots <= :ms)".to_owned());
            cond_vals.insert(":ms".to_owned(), AttributeValue::N(max_pre.to_string()));
        } else {
            cond_parts.push("slots >= :ns".to_owned());
            cond_vals.insert(":ns".to_owned(), AttributeValue::N((-slots).to_string()));
        }
    }
    if bytes != 0 {
        add_parts.push("bytes :db");
        update_vals.insert(":db".to_owned(), AttributeValue::N(bytes.to_string()));
        if bytes > 0 {
            let max_pre = max_bytes - bytes;
            cond_parts.push("(attribute_not_exists(bytes) OR bytes <= :mb)".to_owned());
            cond_vals.insert(":mb".to_owned(), AttributeValue::N(max_pre.to_string()));
        } else {
            cond_parts.push("bytes >= :nb".to_owned());
            cond_vals.insert(":nb".to_owned(), AttributeValue::N((-bytes).to_string()));
        }
    }

    let mut actions = Vec::with_capacity(extra.len() + 1);
    actions.push(TransactWriteAction::Update {
        table_id: state.s3_tables.buckets,
        key: bucket_key(BUCKET_QUOTA, QUOTA_COUNTERS_KEY),
        update: UpdateExpr {
            expression: format!("ADD {}", add_parts.join(", ")),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: update_vals,
        },
        condition: Some(ConditionExpr {
            expression: cond_parts.join(" AND "),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: cond_vals,
        }),
    });
    actions.extend(extra);

    match transact(state, actions) {
        Ok(()) => Ok(()),
        Err(model::Error::Conflict(_)) => {
            let (cur_slots, cur_bytes) = read_quota(&state.s3_tables).map_err(error)?;
            if (slots < 0 && (cur_slots as i128) < -slots)
                || (bytes < 0 && (cur_bytes as i128) < -bytes)
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Native multipart quota underflow"
                ));
            }
            if (slots > 0 && cur_slots as i128 + slots > max_slots)
                || (bytes > 0 && cur_bytes as i128 + bytes > max_bytes)
            {
                return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
            }
            Err(s3s::s3_error!(OperationAborted))
        }
        Err(failure) => Err(error(failure)),
    }
}

pub(super) fn available_creates(state: &crate::server::State) -> S3Result<usize> {
    let (slots, bytes) = read_quota(&state.s3_tables).map_err(error)?;
    let avail_slots = state
        .config
        .multipart
        .max_multipart_uploads
        .saturating_sub(slots as usize);
    let avail_bytes = state.config.limits.max_spool_bytes.saturating_sub(bytes);
    let avail_by_bytes = usize::try_from(avail_bytes / SESSION_CHARGE).unwrap_or(usize::MAX);
    Ok(avail_slots.min(avail_by_bytes))
}

fn delete_data(
    state: &crate::server::State,
    dataset: u64,
    upload: &str,
    data: &str,
) -> S3Result<()> {
    crate::server::safe_id(upload)?;
    crate::server::safe_id(data)?;
    match state.config.multipart.persistent_state.parts.delete_object(
        model::DatasetId(dataset),
        &data_key(upload, data),
        model::ObjectCondition::Any,
    ) {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(failure) => Err(error(failure)),
    }
}

pub(super) fn recover_intent(state: &crate::server::State, record_key: &str) -> S3Result<bool> {
    let Some(intent) = load_intent(state, record_key)? else {
        return Ok(false);
    };
    if record_key != intent_sk(&intent.value.upload, &intent.value.id)
        || !(1..=10000).contains(&intent.value.part)
    {
        return Err(s3s::s3_error!(InternalError));
    }
    let mut upload = load_upload_raw(state, &intent.value.upload)?
        .ok_or_else(|| s3s::s3_error!(InternalError, "Orphaned multipart intent"))?;
    if intent.value.dataset != upload.value.dataset
        || intent.value.new_charge < PART_CHARGE
        || intent
            .value
            .old_data
            .as_ref()
            .is_some_and(|old| old == &intent.value.new_data)
        || intent.value.old_data.is_none() && intent.value.old_charge != 0
        || intent.value.old_data.is_some() && intent.value.old_charge < PART_CHARGE
    {
        return Err(s3s::s3_error!(
            InternalError,
            "Invalid native multipart intent identity/charge"
        ));
    }
    let mut changes = vec![TransactWriteAction::Delete {
        table_id: state.s3_tables.buckets,
        key: bucket_key(BUCKET_INTENT, record_key),
        condition: Some(rev_cond(intent.rev)),
    }];
    let refund = if intent.value.published {
        if let Some(old) = &intent.value.old_data {
            if load_part(state, &upload.value, intent.value.part)?
                .is_some_and(|current| current.value.part.data == *old)
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Cleanup attempted to delete current part"
                ));
            }
            delete_data(state, intent.value.dataset, &intent.value.upload, old)?;
        }
        intent.value.old_charge
    } else {
        if load_part(state, &upload.value, intent.value.part)?
            .is_some_and(|part| part.value.part.data == intent.value.new_data)
        {
            return Err(s3s::s3_error!(
                InternalError,
                "Prepared intent is already visible"
            ));
        }
        delete_data(
            state,
            intent.value.dataset,
            &intent.value.upload,
            &intent.value.new_data,
        )?;
        if upload.value.inflight.as_deref() != Some(&intent.value.id) {
            return Err(s3s::s3_error!(
                InternalError,
                "Multipart intent ownership mismatch"
            ));
        }
        upload.value.inflight = None;
        upload.value.sequence = upload
            .value
            .sequence
            .checked_add(1)
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        let ttl = upload_ttl_secs(&upload.value, state);
        let (upload_item, _) = build_upload_item(&upload.value, ttl)?;
        changes.push(TransactWriteAction::Put {
            table_id: state.s3_tables.uploads,
            item: upload_item,
            condition: Some(rev_cond(upload.rev)),
        });
        intent.value.new_charge
    };
    update(state, 0, -(refund as i128), changes)?;
    state.quota.release(refund);
    Ok(true)
}

pub(super) fn recover_inflight(
    state: &crate::server::State,
    upload: &Loaded<Upload>,
) -> S3Result<()> {
    if let Some(intent) = &upload.value.inflight {
        recover_intent(state, &intent_sk(&upload.value.id, intent))?;
    }
    Ok(())
}

/// Returns true once all payloads and the replay/session record have been removed.
pub(super) fn reap_upload(
    state: &crate::server::State,
    id: &str,
    remaining: &mut usize,
) -> S3Result<bool> {
    let Some(upload) = load_upload_raw(state, id)? else {
        return Ok(true);
    };
    if !matches!(upload.value.phase, Phase::Aborting | Phase::Done) {
        return Ok(false);
    }
    let (pending_keys, _) =
        query_bucket_keys(state, BUCKET_INTENT, Some(&format!("{id}/")), None, 1)?;
    if let Some(rk) = pending_keys.first() {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        recover_intent(state, rk)?;
        return Ok(false);
    }
    let limit = (*remaining).clamp(1, MAX_QUERY_LIMIT.min(128));
    let page = state
        .s3_tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.s3_tables.parts,
            index_name: None,
            key_condition: KeyCondition {
                expression: "upload_id = :id".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":id".to_owned(),
                    AttributeValue::S(id.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit,
            exclusive_start_key: None,
        })
        .map_err(error)?;
    for item in page.items {
        if *remaining == 0 {
            return Ok(false);
        }
        *remaining -= 1;
        let part = decode_item::<PartRecord>(&item)?;
        if part.value.dataset != upload.value.dataset
            || part.value.part.version != 1
            || !(1..=10000).contains(&part.value.part.number)
            || part.value.part.bytes > state.config.limits.max_object_bytes
        {
            return Err(s3s::s3_error!(InternalError));
        }
        delete_data(state, part.value.dataset, id, &part.value.part.data)?;
        let refund = part
            .value
            .part
            .bytes
            .checked_add(PART_CHARGE)
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        let part_del = TransactWriteAction::Delete {
            table_id: state.s3_tables.parts,
            key: part_table_key(id, part.value.part.number),
            condition: Some(rev_cond(part.rev)),
        };
        update(state, 0, -(refund as i128), vec![part_del])?;
        state.quota.release(refund);
    }
    let still_has_parts = !state
        .s3_tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.s3_tables.parts,
            index_name: None,
            key_condition: KeyCondition {
                expression: "upload_id = :id".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":id".to_owned(),
                    AttributeValue::S(id.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit: 1,
            exclusive_start_key: None,
        })
        .map_err(error)?
        .items
        .is_empty();
    if still_has_parts {
        return Ok(false);
    }
    // Completed replay remains until TTL; abort tombstones can be removed after payload cleanup.
    if matches!(upload.value.phase, Phase::Done) {
        delete_bucket_item(state, BUCKET_GC, id)?;
        return Ok(false);
    }
    update(
        state,
        -1,
        -(SESSION_CHARGE as i128),
        vec![
            TransactWriteAction::Delete {
                table_id: state.s3_tables.uploads,
                key: upload_table_key(id),
                condition: Some(rev_cond(upload.rev)),
            },
            TransactWriteAction::Delete {
                table_id: state.s3_tables.buckets,
                key: bucket_key(BUCKET_TTL, &ttl_sk(&upload.value)),
                condition: None,
            },
            TransactWriteAction::Delete {
                table_id: state.s3_tables.buckets,
                key: bucket_key(BUCKET_GC, id),
                condition: None,
            },
        ],
    )?;
    state.quota.release(SESSION_CHARGE);
    Ok(true)
}
