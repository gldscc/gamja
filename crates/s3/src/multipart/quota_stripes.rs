use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use contracts::table::{
    AttributeValue, ConditionExpr, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction, UpdateExpr,
};
use s3s::S3Result;

use super::{records::*, *};

const MAX_QUOTA_CAS_RETRIES: usize = 12;
static STRIPE_CURSOR: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn active_slot_stripes(max_slots: u64) -> usize {
    usize::try_from(max_slots)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn active_byte_stripes(max_bytes: u64) -> usize {
    usize::try_from(max_bytes / SESSION_CHARGE)
        .unwrap_or(QUOTA_STRIPES)
        .clamp(1, QUOTA_STRIPES)
}

#[inline]
fn stripe_cap(max_total: u64, active: usize, stripe: usize) -> u64 {
    if stripe >= active {
        return 0;
    }
    let active_u64 = active as u64;
    let base = max_total / active_u64;
    let rem = max_total % active_u64;
    base + u64::from((stripe as u64) < rem)
}

fn build_stripe_add_action(
    table_id: contracts::table::TableId,
    stripe: usize,
    slots: i128,
    bytes: i128,
    max_pre_slots: Option<u64>,
    max_pre_bytes: Option<u64>,
) -> TransactWriteAction {
    let mut add_parts = Vec::new();
    let mut update_vals = BTreeMap::new();
    let mut cond_parts = Vec::new();
    let mut cond_vals = BTreeMap::new();

    if slots != 0 {
        add_parts.push("slots :ds");
        update_vals.insert(":ds".to_owned(), AttributeValue::N(slots.to_string()));
        if slots > 0 {
            let bound = max_pre_slots.unwrap_or(0);
            cond_parts.push("(attribute_not_exists(slots) OR slots <= :ms)".to_owned());
            cond_vals.insert(":ms".to_owned(), AttributeValue::N(bound.to_string()));
        } else {
            cond_parts.push("slots >= :ns".to_owned());
            cond_vals.insert(":ns".to_owned(), AttributeValue::N((-slots).to_string()));
        }
    }
    if bytes != 0 {
        add_parts.push("bytes :db");
        update_vals.insert(":db".to_owned(), AttributeValue::N(bytes.to_string()));
        if bytes > 0 {
            let bound = max_pre_bytes.unwrap_or(0);
            cond_parts.push("(attribute_not_exists(bytes) OR bytes <= :mb)".to_owned());
            cond_vals.insert(":mb".to_owned(), AttributeValue::N(bound.to_string()));
        } else {
            cond_parts.push("bytes >= :nb".to_owned());
            cond_vals.insert(":nb".to_owned(), AttributeValue::N((-bytes).to_string()));
        }
    }

    TransactWriteAction::Update {
        table_id,
        key: multipart_key(&quota_stripe_pk(stripe), QUOTA_SK),
        update: UpdateExpr {
            expression: format!("ADD {}", add_parts.join(", ")),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: update_vals,
        },
        condition: (!cond_parts.is_empty()).then(|| ConditionExpr {
            expression: cond_parts.join(" AND "),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: cond_vals,
        }),
    }
}

fn sum_stripes(stripes: &[(u64, u64); QUOTA_STRIPES]) -> (u64, u64) {
    let mut slots = 0u64;
    let mut bytes = 0u64;
    for &(s, b) in stripes {
        slots = slots.saturating_add(s);
        bytes = bytes.saturating_add(b);
    }
    (slots, bytes)
}

fn plan_charge_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    need_slots: u64,
    need_bytes: u64,
    max_slots: u64,
    max_bytes: u64,
    offset: usize,
) -> Option<Vec<(usize, u64, u64)>> {
    let s_active = active_slot_stripes(max_slots);
    let b_active = active_byte_stripes(max_bytes);
    let mut rem_s = need_slots;
    let mut rem_b = need_bytes;
    let mut alloc: BTreeMap<usize, (u64, u64)> = BTreeMap::new();

    for i in 0..QUOTA_STRIPES {
        if rem_s == 0 && rem_b == 0 {
            break;
        }
        let idx = (offset + i) % QUOTA_STRIPES;
        let s_cap = stripe_cap(max_slots, s_active, idx);
        let b_cap = stripe_cap(max_bytes, b_active, idx);
        let avail_s = s_cap.saturating_sub(stripes[idx].0);
        let avail_b = b_cap.saturating_sub(stripes[idx].1);
        let take_s = avail_s.min(rem_s);
        let take_b = avail_b.min(rem_b);
        if take_s > 0 || take_b > 0 {
            alloc.insert(idx, (take_s, take_b));
            rem_s -= take_s;
            rem_b -= take_b;
        }
    }
    if rem_s > 0 || rem_b > 0 {
        return None;
    }
    Some(alloc.into_iter().map(|(idx, (s, b))| (idx, s, b)).collect())
}

fn rollback_pre_reserved(state: &crate::server::State, reserved: &[(usize, u64, u64)]) {
    for chunk in reserved.chunks(MAX_TRANSACT_WRITE_ITEMS) {
        let actions: Vec<TransactWriteAction> = chunk
            .iter()
            .map(|&(idx, s, b)| {
                build_stripe_add_action(
                    state.s3_tables.multipart,
                    idx,
                    -(s as i128),
                    -(b as i128),
                    None,
                    None,
                )
            })
            .collect();
        let _ = transact(state, actions);
    }
}

fn update_charge(
    state: &crate::server::State,
    slots: u64,
    bytes: u64,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    let max_slots = state.config.multipart.max_multipart_uploads as u64;
    let max_bytes = state.config.limits.max_spool_bytes;
    let s_active = active_slot_stripes(max_slots);
    let b_active = active_byte_stripes(max_bytes);
    let active_for_fast = if slots > 0 && bytes > 0 {
        s_active.min(b_active)
    } else if slots > 0 {
        s_active
    } else {
        b_active
    };
    let start = STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active_for_fast;

    // Fast path: 0-read single-stripe conditional update within static fair-share bounds.
    let fast_s_cap = stripe_cap(max_slots, s_active, start);
    let fast_b_cap = stripe_cap(max_bytes, b_active, start);
    if (slots == 0 || slots <= fast_s_cap) && (bytes == 0 || bytes <= fast_b_cap) {
        let mut actions = Vec::with_capacity(extra.len() + 1);
        actions.push(build_stripe_add_action(
            state.s3_tables.multipart,
            start,
            slots as i128,
            bytes as i128,
            (slots > 0).then(|| fast_s_cap - slots),
            (bytes > 0).then(|| fast_b_cap - bytes),
        ));
        actions.extend(extra.iter().cloned());
        match transact(state, actions) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {}
            Err(failure) => return Err(error(failure)),
        }
    }

    // Multi-stripe / retry path: read all 64 stripes in one BatchGetReq and allocate strictly
    // within per-stripe fair-share caps (`sum(cap) == max_total` exact invariant).
    let max_with_extra = MAX_TRANSACT_WRITE_ITEMS.saturating_sub(extra.len()).max(1);
    let mut pre_reserved: Vec<(usize, u64, u64)> = Vec::new();
    let mut rem_slots = slots;
    let mut rem_bytes = bytes;
    let mut last_snapshot: Option<Vec<(usize, u64, u64)>> = None;

    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = match read_quota_stripes(&state.s3_tables) {
            Ok(s) => s,
            Err(failure) => {
                rollback_pre_reserved(state, &pre_reserved);
                return Err(error(failure));
            }
        };
        let (total_slots, total_bytes) = sum_stripes(&stripes);
        if (rem_slots > 0 && total_slots.saturating_add(rem_slots) > max_slots)
            || (rem_bytes > 0 && total_bytes.saturating_add(rem_bytes) > max_bytes)
        {
            rollback_pre_reserved(state, &pre_reserved);
            return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
        }
        if let Some(prev) = &last_snapshot
            && !extra.is_empty()
            && prev.iter().all(|&(idx, s, b)| stripes[idx] == (s, b))
        {
            rollback_pre_reserved(state, &pre_reserved);
            return Err(s3s::s3_error!(OperationAborted));
        }

        let offset = (start + attempt) % QUOTA_STRIPES;
        let Some(plan) =
            plan_charge_stripes(&stripes, rem_slots, rem_bytes, max_slots, max_bytes, offset)
        else {
            rollback_pre_reserved(state, &pre_reserved);
            return Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"));
        };

        if plan.len() > max_with_extra {
            let chunk_len = MAX_TRANSACT_WRITE_ITEMS.min(plan.len() - 1);
            let chunk = &plan[..chunk_len];
            let mut actions = Vec::with_capacity(chunk.len());
            let mut got_s = 0u64;
            let mut got_b = 0u64;
            for &(idx, ds, db) in chunk {
                let s_cap = stripe_cap(max_slots, s_active, idx);
                let b_cap = stripe_cap(max_bytes, b_active, idx);
                actions.push(build_stripe_add_action(
                    state.s3_tables.multipart,
                    idx,
                    ds as i128,
                    db as i128,
                    (ds > 0).then(|| s_cap - ds),
                    (db > 0).then(|| b_cap - db),
                ));
                got_s += ds;
                got_b += db;
            }
            match transact(state, actions) {
                Ok(()) => {
                    pre_reserved.extend_from_slice(chunk);
                    rem_slots -= got_s;
                    rem_bytes -= got_b;
                    last_snapshot = None;
                    continue;
                }
                Err(model::Error::Conflict(_)) => {
                    last_snapshot = None;
                    continue;
                }
                Err(failure) => {
                    rollback_pre_reserved(state, &pre_reserved);
                    return Err(error(failure));
                }
            }
        }

        let snap: Vec<(usize, u64, u64)> = plan
            .iter()
            .map(|&(idx, _, _)| (idx, stripes[idx].0, stripes[idx].1))
            .collect();
        let mut actions = Vec::with_capacity(plan.len() + extra.len());
        for &(idx, ds, db) in &plan {
            let s_cap = stripe_cap(max_slots, s_active, idx);
            let b_cap = stripe_cap(max_bytes, b_active, idx);
            actions.push(build_stripe_add_action(
                state.s3_tables.multipart,
                idx,
                ds as i128,
                db as i128,
                (ds > 0).then(|| s_cap - ds),
                (db > 0).then(|| b_cap - db),
            ));
        }
        actions.extend(extra.iter().cloned());
        match transact(state, actions) {
            Ok(()) => {
                if plan.len() > 1 {
                    STRIPE_CURSOR.fetch_add(plan.len() - 1, Ordering::Relaxed);
                }
                return Ok(());
            }
            Err(model::Error::Conflict(_)) => {
                last_snapshot = Some(snap);
                continue;
            }
            Err(failure) => {
                rollback_pre_reserved(state, &pre_reserved);
                return Err(error(failure));
            }
        }
    }
    rollback_pre_reserved(state, &pre_reserved);
    Err(s3s::s3_error!(OperationAborted))
}

fn plan_refund_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    mut need_slots: u64,
    mut need_bytes: u64,
) -> Vec<(usize, u64, u64)> {
    let mut order: Vec<usize> = (0..QUOTA_STRIPES).collect();
    order.sort_unstable_by(|&a, &b| {
        stripes[b]
            .1
            .cmp(&stripes[a].1)
            .then_with(|| stripes[b].0.cmp(&stripes[a].0))
    });
    let mut plan = Vec::new();
    for idx in order {
        if need_slots == 0 && need_bytes == 0 {
            break;
        }
        let take_s = stripes[idx].0.min(need_slots);
        let take_b = stripes[idx].1.min(need_bytes);
        if take_s > 0 || take_b > 0 {
            plan.push((idx, take_s, take_b));
            need_slots -= take_s;
            need_bytes -= take_b;
        }
    }
    plan
}

fn update_refund(
    state: &crate::server::State,
    mut rem_slots: u64,
    mut rem_bytes: u64,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    let max_stripe_ops_with_extra = MAX_TRANSACT_WRITE_ITEMS.saturating_sub(extra.len()).max(1);
    for _ in 0..MAX_QUOTA_CAS_RETRIES {
        let stripes = read_quota_stripes(&state.s3_tables).map_err(error)?;
        let (total_slots, total_bytes) = sum_stripes(&stripes);
        if total_slots < rem_slots || total_bytes < rem_bytes {
            return Err(s3s::s3_error!(
                InternalError,
                "Native multipart quota underflow"
            ));
        }
        let plan = plan_refund_stripes(&stripes, rem_slots, rem_bytes);
        if plan.len() > max_stripe_ops_with_extra {
            let chunk = &plan[..MAX_TRANSACT_WRITE_ITEMS.min(plan.len() - 1)];
            let mut drain_actions = Vec::with_capacity(chunk.len());
            let mut drained_s = 0u64;
            let mut drained_b = 0u64;
            for &(idx, s, b) in chunk {
                drain_actions.push(build_stripe_add_action(
                    state.s3_tables.multipart,
                    idx,
                    -(s as i128),
                    -(b as i128),
                    None,
                    None,
                ));
                drained_s += s;
                drained_b += b;
            }
            match transact(state, drain_actions) {
                Ok(()) => {
                    rem_slots -= drained_s;
                    rem_bytes -= drained_b;
                    continue;
                }
                Err(model::Error::Conflict(_)) => continue,
                Err(failure) => return Err(error(failure)),
            }
        }
        let snapshot_targets: Vec<(usize, u64, u64)> = plan
            .iter()
            .map(|&(idx, _, _)| (idx, stripes[idx].0, stripes[idx].1))
            .collect();
        let mut actions = Vec::with_capacity(plan.len() + extra.len());
        for &(idx, s, b) in &plan {
            actions.push(build_stripe_add_action(
                state.s3_tables.multipart,
                idx,
                -(s as i128),
                -(b as i128),
                None,
                None,
            ));
        }
        actions.extend(extra.iter().cloned());
        match transact(state, actions) {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_)) => {
                if !extra.is_empty() {
                    let after = read_quota_stripes(&state.s3_tables).map_err(error)?;
                    if snapshot_targets
                        .iter()
                        .all(|&(idx, s, b)| after[idx] == (s, b))
                    {
                        return Err(s3s::s3_error!(OperationAborted));
                    }
                }
                continue;
            }
            Err(failure) => return Err(error(failure)),
        }
    }
    Err(s3s::s3_error!(OperationAborted))
}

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
    if slots >= 0 && bytes >= 0 {
        return update_charge(state, slots as u64, bytes as u64, extra);
    }
    if slots <= 0 && bytes <= 0 {
        return update_refund(state, (-slots) as u64, (-bytes) as u64, extra);
    }
    Err(s3s::s3_error!(InternalError))
}
