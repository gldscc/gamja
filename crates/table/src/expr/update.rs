//! Atomic `UpdateExpression` execution, exact decimal arithmetic, and `ReturnValues`.

pub use super::decimal::decimal_add;
use super::{
    ast::{AttrPath, PathSegment, UpdatePlan, UpdateValueExpr},
    eval::{apply_projection_refs, resolve_path},
};
use contracts::table::{
    AttributeValue, Item, KeySchema, MAX_ITEM_BYTES, ReturnValues, TableKey, cmp_number_str,
    validate_item_with_limit,
};
use model::{Error, Result};
use std::{borrow::Cow, cmp::Ordering, collections::BTreeMap};

/// Applies a compiled `UpdatePlan` atomically against `current`, enforcing the default 400 KiB limit.
pub fn apply_update(
    plan: &UpdatePlan,
    current: Option<&Item>,
    key: &TableKey,
    key_schema: &KeySchema,
    values: &BTreeMap<String, AttributeValue>,
    return_values: ReturnValues,
) -> Result<(Item, Option<Item>)> {
    apply_update_with_limit(
        plan,
        current,
        key,
        key_schema,
        values,
        return_values,
        MAX_ITEM_BYTES,
    )
}

/// Applies a compiled `UpdatePlan` atomically against `current` enforcing `max_item_bytes`.
pub fn apply_update_with_limit(
    plan: &UpdatePlan,
    current: Option<&Item>,
    key: &TableKey,
    key_schema: &KeySchema,
    values: &BTreeMap<String, AttributeValue>,
    return_values: ReturnValues,
    max_item_bytes: usize,
) -> Result<(Item, Option<Item>)> {
    key.validate()?;
    key_schema.validate()?;
    reject_key_mutation(plan, key_schema)?;

    let mut working = match current {
        Some(item) => item.clone(),
        None => seed_item_from_key(key, key_schema),
    };

    // Evaluate SET RHS expressions against the pre-mutation view so clauses are order-independent.
    let mut evaluated_sets = Vec::with_capacity(plan.sets.len());
    for action in &plan.sets {
        let new_val = eval_update_value(&action.value, &working, values)?;
        evaluated_sets.push((&action.path, new_val));
    }

    let mut evaluated_adds = Vec::with_capacity(plan.adds.len());
    for action in &plan.adds {
        let delta = values.get(&action.value).ok_or(Error::InvalidArgument(
            "missing :value in ADD action".into(),
        ))?;
        let next_val = compute_add_value(resolve_path(&working, &action.path), delta)?;
        evaluated_adds.push((&action.path, next_val));
    }

    let mut evaluated_deletes = Vec::with_capacity(plan.deletes.len());
    for action in &plan.deletes {
        let subset = values.get(&action.value).ok_or(Error::InvalidArgument(
            "missing :value in DELETE action".into(),
        ))?;
        let next_val = compute_delete_value(resolve_path(&working, &action.path), subset)?;
        evaluated_deletes.push((&action.path, next_val));
    }

    for (path, val) in evaluated_sets {
        set_at_path(&mut working, path, val)?;
    }
    for (path, val) in evaluated_adds {
        set_at_path(&mut working, path, val)?;
    }
    for (path, maybe_val) in evaluated_deletes {
        match maybe_val {
            Some(Some(val)) => set_at_path(&mut working, path, val)?,
            Some(None) => {
                remove_at_path(&mut working, path)?;
            }
            None => {}
        }
    }

    // Apply list removals in descending index order so earlier indices do not shift later ones.
    let mut removes: Vec<&AttrPath> = plan.removes.iter().collect();
    removes.sort_by(|a, b| {
        let ia = match a.0.last() {
            Some(PathSegment::Index(i)) => *i,
            _ => 0,
        };
        let ib = match b.0.last() {
            Some(PathSegment::Index(i)) => *i,
            _ => 0,
        };
        ib.cmp(&ia)
    });
    for path in removes {
        remove_at_path(&mut working, path)?;
    }

    validate_item_with_limit(&working, max_item_bytes)?;

    let returned = compute_update_return(return_values, current, &working, plan)?;
    Ok((working, returned))
}

/// Computes `ReturnValues` for `PutItem` or `DeleteItem`.
pub fn compute_put_delete_return(
    return_values: ReturnValues,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<Option<Item>> {
    match return_values {
        ReturnValues::None => Ok(None),
        ReturnValues::AllOld => Ok(old_item.cloned()),
        ReturnValues::AllNew => Ok(new_item.cloned()),
        ReturnValues::UpdatedOld | ReturnValues::UpdatedNew => Err(Error::InvalidArgument(
            "UpdatedOld and UpdatedNew are only supported for UpdateItem".into(),
        )),
    }
}

fn compute_update_return(
    return_values: ReturnValues,
    old_item: Option<&Item>,
    new_item: &Item,
    plan: &UpdatePlan,
) -> Result<Option<Item>> {
    match return_values {
        ReturnValues::None => Ok(None),
        ReturnValues::AllOld => Ok(old_item.cloned()),
        ReturnValues::AllNew => Ok(Some(new_item.clone())),
        ReturnValues::UpdatedOld => {
            let Some(old) = old_item else {
                return Ok(None);
            };
            let paths = updated_paths(plan);
            let projected = apply_projection_refs(old, &paths)?;
            Ok(if projected.is_empty() {
                None
            } else {
                Some(projected)
            })
        }
        ReturnValues::UpdatedNew => {
            let paths = updated_paths(plan);
            let projected = apply_projection_refs(new_item, &paths)?;
            Ok(if projected.is_empty() {
                None
            } else {
                Some(projected)
            })
        }
    }
}

fn updated_paths(plan: &UpdatePlan) -> Vec<&AttrPath> {
    let mut out = Vec::with_capacity(
        plan.sets.len() + plan.removes.len() + plan.adds.len() + plan.deletes.len(),
    );
    out.extend(plan.sets.iter().map(|s| &s.path));
    out.extend(plan.removes.iter());
    out.extend(plan.adds.iter().map(|a| &a.path));
    out.extend(plan.deletes.iter().map(|d| &d.path));
    out
}

fn seed_item_from_key(key: &TableKey, schema: &KeySchema) -> Item {
    let mut item = Item::new();
    item.insert(
        schema.partition_key.name.clone(),
        key.pk.to_attribute_value(),
    );
    if let (Some(sk_attr), Some(sk_val)) = (&schema.sort_key, &key.sk) {
        item.insert(sk_attr.name.clone(), sk_val.to_attribute_value());
    }
    item
}

fn reject_key_mutation(plan: &UpdatePlan, schema: &KeySchema) -> Result<()> {
    let sk_name = schema.sort_key.as_ref().map(|s| s.name.as_str());
    let check = |path: &AttrPath| -> Result<()> {
        if let Some(top) = path.top_attr()
            && (top == schema.partition_key.name || sk_name == Some(top))
        {
            return Err(Error::InvalidArgument(
                "update expression cannot modify primary key attributes".into(),
            ));
        }
        Ok(())
    };
    for s in &plan.sets {
        check(&s.path)?;
    }
    for r in &plan.removes {
        check(r)?;
    }
    for a in &plan.adds {
        check(&a.path)?;
    }
    for d in &plan.deletes {
        check(&d.path)?;
    }
    Ok(())
}

fn eval_update_value(
    expr: &UpdateValueExpr,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<AttributeValue> {
    match expr {
        UpdateValueExpr::Path(path) => {
            resolve_path(item, path)
                .cloned()
                .ok_or(Error::InvalidArgument(
                    "referenced path in update expression does not exist".into(),
                ))
        }
        UpdateValueExpr::Value(name) => values.get(name).cloned().ok_or(Error::InvalidArgument(
            "missing expression attribute value".into(),
        )),
        UpdateValueExpr::IfNotExists { path, fallback } => {
            if let Some(existing) = resolve_path(item, path) {
                Ok(existing.clone())
            } else {
                eval_update_value(fallback, item, values)
            }
        }
        UpdateValueExpr::ListAppend { first, second } => {
            let a = eval_update_value(first, item, values)?;
            let b = eval_update_value(second, item, values)?;
            match (a, b) {
                (AttributeValue::L(mut la), AttributeValue::L(lb)) => {
                    la.extend(lb);
                    Ok(AttributeValue::L(la))
                }
                _ => Err(Error::InvalidArgument(
                    "list_append operands must both be lists".into(),
                )),
            }
        }
        UpdateValueExpr::Plus(lhs, rhs) => {
            let na = eval_number_cow(
                lhs,
                item,
                values,
                "'+' arithmetic operands must both be numbers",
            )?;
            let nb = eval_number_cow(
                rhs,
                item,
                values,
                "'+' arithmetic operands must both be numbers",
            )?;
            Ok(AttributeValue::N(decimal_add(&na, &nb, false)?))
        }
        UpdateValueExpr::Minus(lhs, rhs) => {
            let na = eval_number_cow(
                lhs,
                item,
                values,
                "'-' arithmetic operands must both be numbers",
            )?;
            let nb = eval_number_cow(
                rhs,
                item,
                values,
                "'-' arithmetic operands must both be numbers",
            )?;
            Ok(AttributeValue::N(decimal_add(&na, &nb, true)?))
        }
    }
}

fn eval_number_cow<'a>(
    expr: &'a UpdateValueExpr,
    item: &'a Item,
    values: &'a BTreeMap<String, AttributeValue>,
    type_err: &'static str,
) -> Result<Cow<'a, str>> {
    let borrowed = match expr {
        UpdateValueExpr::Path(path) => resolve_path(item, path).ok_or(Error::InvalidArgument(
            "referenced path in update expression does not exist".into(),
        ))?,
        UpdateValueExpr::Value(name) => values.get(name).ok_or(Error::InvalidArgument(
            "missing expression attribute value".into(),
        ))?,
        UpdateValueExpr::IfNotExists { path, fallback } => match resolve_path(item, path) {
            Some(existing) => existing,
            None => return eval_number_cow(fallback, item, values, type_err),
        },
        _ => {
            return match eval_update_value(expr, item, values)? {
                AttributeValue::N(n) => Ok(Cow::Owned(n)),
                _ => Err(Error::InvalidArgument(type_err.into())),
            };
        }
    };
    match borrowed {
        AttributeValue::N(n) => Ok(Cow::Borrowed(n.as_str())),
        _ => Err(Error::InvalidArgument(type_err.into())),
    }
}

fn compute_add_value(
    existing: Option<&AttributeValue>,
    delta: &AttributeValue,
) -> Result<AttributeValue> {
    match (existing, delta) {
        (
            None,
            AttributeValue::N(_)
            | AttributeValue::Ss(_)
            | AttributeValue::Ns(_)
            | AttributeValue::Bs(_),
        ) => Ok(delta.clone()),
        (Some(AttributeValue::N(cur)), AttributeValue::N(d)) => {
            Ok(AttributeValue::N(decimal_add(cur, d, false)?))
        }
        (Some(AttributeValue::Ss(cur)), AttributeValue::Ss(d)) => {
            let mut merged = cur.clone();
            for s in d {
                if !merged.contains(s) {
                    merged.push(s.clone());
                }
            }
            Ok(AttributeValue::Ss(merged))
        }
        (Some(AttributeValue::Bs(cur)), AttributeValue::Bs(d)) => {
            let mut merged = cur.clone();
            for b in d {
                if !merged.contains(b) {
                    merged.push(b.clone());
                }
            }
            Ok(AttributeValue::Bs(merged))
        }
        (Some(AttributeValue::Ns(cur)), AttributeValue::Ns(d)) => {
            let mut merged = cur.clone();
            for n in d {
                let mut dup = false;
                for existing_n in &merged {
                    if cmp_number_str(existing_n, n)? == Ordering::Equal {
                        dup = true;
                        break;
                    }
                }
                if !dup {
                    merged.push(n.clone());
                }
            }
            Ok(AttributeValue::Ns(merged))
        }
        _ => Err(Error::InvalidArgument(
            "ADD is only supported for matching Number or Set attribute types".into(),
        )),
    }
}

fn compute_delete_value(
    existing: Option<&AttributeValue>,
    subset: &AttributeValue,
) -> Result<Option<Option<AttributeValue>>> {
    match (existing, subset) {
        (None, AttributeValue::Ss(_) | AttributeValue::Ns(_) | AttributeValue::Bs(_)) => Ok(None),
        (Some(AttributeValue::Ss(cur)), AttributeValue::Ss(sub)) => {
            let next: Vec<String> = cur.iter().filter(|s| !sub.contains(s)).cloned().collect();
            Ok(Some((!next.is_empty()).then_some(AttributeValue::Ss(next))))
        }
        (Some(AttributeValue::Bs(cur)), AttributeValue::Bs(sub)) => {
            let next: Vec<Vec<u8>> = cur.iter().filter(|b| !sub.contains(b)).cloned().collect();
            Ok(Some((!next.is_empty()).then_some(AttributeValue::Bs(next))))
        }
        (Some(AttributeValue::Ns(cur)), AttributeValue::Ns(sub)) => {
            let mut next = Vec::with_capacity(cur.len());
            for elem in cur {
                let mut remove = false;
                for s in sub {
                    if cmp_number_str(elem, s)? == Ordering::Equal {
                        remove = true;
                        break;
                    }
                }
                if !remove {
                    next.push(elem.clone());
                }
            }
            Ok(Some((!next.is_empty()).then_some(AttributeValue::Ns(next))))
        }
        _ => Err(Error::InvalidArgument(
            "DELETE is only supported for matching Set attribute types".into(),
        )),
    }
}

fn set_at_path(item: &mut Item, path: &AttrPath, val: AttributeValue) -> Result<()> {
    let Some((first, rest)) = path.0.split_first() else {
        return Err(Error::InvalidArgument("empty update path".into()));
    };
    let PathSegment::Attr(name) = first else {
        return Err(Error::InvalidArgument(
            "update path must start with attribute".into(),
        ));
    };
    if rest.is_empty() {
        if let Some(slot) = item.get_mut(name) {
            *slot = val;
        } else {
            item.insert(name.clone(), val);
        }
        return Ok(());
    }
    let child = item.get_mut(name).ok_or(Error::InvalidArgument(
        "document path provided in update expression is invalid for update".into(),
    ))?;
    set_nested(child, rest, val)
}

fn set_nested(
    cur: &mut AttributeValue,
    segments: &[PathSegment],
    val: AttributeValue,
) -> Result<()> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(());
    };
    match (cur, first) {
        (AttributeValue::M(map), PathSegment::Attr(name)) => {
            if rest.is_empty() {
                if let Some(slot) = map.get_mut(name) {
                    *slot = val;
                } else {
                    map.insert(name.clone(), val);
                }
                Ok(())
            } else {
                let next = map.get_mut(name).ok_or(Error::InvalidArgument(
                    "document path provided in update expression is invalid for update".into(),
                ))?;
                set_nested(next, rest, val)
            }
        }
        (AttributeValue::L(list), PathSegment::Index(idx)) => {
            if rest.is_empty() {
                if *idx < list.len() {
                    list[*idx] = val;
                } else {
                    list.push(val);
                }
                Ok(())
            } else {
                let next = list.get_mut(*idx).ok_or(Error::InvalidArgument(
                    "list index out of bounds in update path".into(),
                ))?;
                set_nested(next, rest, val)
            }
        }
        _ => Err(Error::InvalidArgument(
            "document path provided in update expression is invalid for update".into(),
        )),
    }
}

fn remove_at_path(item: &mut Item, path: &AttrPath) -> Result<()> {
    let Some((first, rest)) = path.0.split_first() else {
        return Ok(());
    };
    let PathSegment::Attr(name) = first else {
        return Err(Error::InvalidArgument(
            "remove path must start with attribute".into(),
        ));
    };
    if rest.is_empty() {
        item.remove(name);
        return Ok(());
    }
    if let Some(child) = item.get_mut(name) {
        remove_nested(child, rest);
    }
    Ok(())
}

fn remove_nested(cur: &mut AttributeValue, segments: &[PathSegment]) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };
    match (cur, first) {
        (AttributeValue::M(map), PathSegment::Attr(name)) => {
            if rest.is_empty() {
                map.remove(name);
            } else if let Some(next) = map.get_mut(name) {
                remove_nested(next, rest);
            }
        }
        (AttributeValue::L(list), PathSegment::Index(idx)) => {
            if rest.is_empty() {
                if *idx < list.len() {
                    list.remove(*idx);
                }
            } else if let Some(next) = list.get_mut(*idx) {
                remove_nested(next, rest);
            }
        }
        _ => {}
    }
}
