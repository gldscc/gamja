//! Atomic `UpdateExpression` execution, exact decimal arithmetic, and `ReturnValues`.

use super::{
    ast::{AttrPath, PathSegment, UpdatePlan, UpdateValueExpr},
    eval::{apply_projection, resolve_path},
};
use contracts::table::{
    AttributeValue, Item, KeySchema, MAX_NUMBER_STR_BYTES, ReturnValues, TableKey, cmp_number_str,
    encode_canonical_number, validate_item,
};
use model::{Error, Result};
use std::{cmp::Ordering, collections::BTreeMap};

/// Applies a compiled `UpdatePlan` atomically against `current`, returning `(new_item, returned)`.
pub fn apply_update(
    plan: &UpdatePlan,
    current: Option<&Item>,
    key: &TableKey,
    key_schema: &KeySchema,
    values: &BTreeMap<String, AttributeValue>,
    return_values: ReturnValues,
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
        let delta = values
            .get(&action.value)
            .ok_or(Error::InvalidArgument("missing :value in ADD action"))?;
        let next_val = compute_add_value(resolve_path(&working, &action.path), delta)?;
        evaluated_adds.push((&action.path, next_val));
    }

    let mut evaluated_deletes = Vec::with_capacity(plan.deletes.len());
    for action in &plan.deletes {
        let subset = values
            .get(&action.value)
            .ok_or(Error::InvalidArgument("missing :value in DELETE action"))?;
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

    validate_item(&working)?;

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
            "UpdatedOld and UpdatedNew are only supported for UpdateItem",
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
            let projected = apply_projection(old, &paths)?;
            Ok(if projected.is_empty() {
                None
            } else {
                Some(projected)
            })
        }
        ReturnValues::UpdatedNew => {
            let paths = updated_paths(plan);
            let projected = apply_projection(new_item, &paths)?;
            Ok(if projected.is_empty() {
                None
            } else {
                Some(projected)
            })
        }
    }
}

fn updated_paths(plan: &UpdatePlan) -> Vec<AttrPath> {
    let mut out = Vec::with_capacity(
        plan.sets.len() + plan.removes.len() + plan.adds.len() + plan.deletes.len(),
    );
    out.extend(plan.sets.iter().map(|s| s.path.clone()));
    out.extend(plan.removes.iter().cloned());
    out.extend(plan.adds.iter().map(|a| a.path.clone()));
    out.extend(plan.deletes.iter().map(|d| d.path.clone()));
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
                "update expression cannot modify primary key attributes",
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
                    "referenced path in update expression does not exist",
                ))
        }
        UpdateValueExpr::Value(name) => values
            .get(name)
            .cloned()
            .ok_or(Error::InvalidArgument("missing expression attribute value")),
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
                    "list_append operands must both be lists",
                )),
            }
        }
        UpdateValueExpr::Plus(lhs, rhs) => {
            let a = eval_update_value(lhs, item, values)?;
            let b = eval_update_value(rhs, item, values)?;
            match (&a, &b) {
                (AttributeValue::N(na), AttributeValue::N(nb)) => {
                    Ok(AttributeValue::N(decimal_add(na, nb, false)?))
                }
                _ => Err(Error::InvalidArgument(
                    "'+' arithmetic operands must both be numbers",
                )),
            }
        }
        UpdateValueExpr::Minus(lhs, rhs) => {
            let a = eval_update_value(lhs, item, values)?;
            let b = eval_update_value(rhs, item, values)?;
            match (&a, &b) {
                (AttributeValue::N(na), AttributeValue::N(nb)) => {
                    Ok(AttributeValue::N(decimal_add(na, nb, true)?))
                }
                _ => Err(Error::InvalidArgument(
                    "'-' arithmetic operands must both be numbers",
                )),
            }
        }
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
            "ADD is only supported for matching Number or Set attribute types",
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
            "DELETE is only supported for matching Set attribute types",
        )),
    }
}

fn set_at_path(item: &mut Item, path: &AttrPath, val: AttributeValue) -> Result<()> {
    let Some((first, rest)) = path.0.split_first() else {
        return Err(Error::InvalidArgument("empty update path"));
    };
    let PathSegment::Attr(name) = first else {
        return Err(Error::InvalidArgument(
            "update path must start with attribute",
        ));
    };
    if rest.is_empty() {
        item.insert(name.clone(), val);
        return Ok(());
    }
    let child = item.get_mut(name).ok_or(Error::InvalidArgument(
        "document path provided in update expression is invalid for update",
    ))?;
    set_nested(child, rest, val)
}

fn set_nested(
    cur: &mut AttributeValue,
    segments: &[PathSegment],
    val: AttributeValue,
) -> Result<()> {
    let (first, rest) = segments.split_first().unwrap();
    match (cur, first) {
        (AttributeValue::M(map), PathSegment::Attr(name)) => {
            if rest.is_empty() {
                map.insert(name.clone(), val);
                Ok(())
            } else {
                let next = map.get_mut(name).ok_or(Error::InvalidArgument(
                    "document path provided in update expression is invalid for update",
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
                    "list index out of bounds in update path",
                ))?;
                set_nested(next, rest, val)
            }
        }
        _ => Err(Error::InvalidArgument(
            "document path provided in update expression is invalid for update",
        )),
    }
}

fn remove_at_path(item: &mut Item, path: &AttrPath) -> Result<()> {
    let Some((first, rest)) = path.0.split_first() else {
        return Ok(());
    };
    let PathSegment::Attr(name) = first else {
        return Err(Error::InvalidArgument(
            "remove path must start with attribute",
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
    let (first, rest) = segments.split_first().unwrap();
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

#[derive(Clone)]
struct ParsedDecimal {
    negative: bool,
    // Value is (-1)^negative * int_digits * 10^scale
    digits: Vec<u8>,
    scale: i32,
}

fn parse_decimal(raw: &str) -> Result<ParsedDecimal> {
    let mut check = Vec::new();
    encode_canonical_number(raw, &mut check)?;
    let bytes = raw.as_bytes();
    let (negative, rest) = match bytes[0] {
        b'-' => (true, &raw[1..]),
        b'+' => (false, &raw[1..]),
        _ => (false, raw),
    };
    let (mantissa, exp_str) = match rest.find(['e', 'E']) {
        Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
        None => (rest, None),
    };
    let exp: i32 = match exp_str {
        Some(s) => s
            .parse::<i32>()
            .map_err(|_| Error::InvalidArgument("invalid decimal exponent"))?,
        None => 0,
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(pos) => (&mantissa[..pos], Some(&mantissa[pos + 1..])),
        None => (mantissa, None),
    };
    let frac_len = frac_part.map_or(0, str::len) as i32;
    let mut digits = Vec::with_capacity(int_part.len() + frac_part.map_or(0, str::len));
    for b in int_part
        .bytes()
        .chain(frac_part.into_iter().flat_map(|f| f.bytes()))
    {
        digits.push(b - b'0');
    }
    Ok(ParsedDecimal {
        negative,
        digits,
        scale: exp - frac_len,
    })
}

/// Exact base-10 decimal addition (`a + b` or `a - b`).
pub fn decimal_add(a_raw: &str, b_raw: &str, subtract: bool) -> Result<String> {
    let a = parse_decimal(a_raw)?;
    let mut b = parse_decimal(b_raw)?;
    if subtract {
        b.negative = !b.negative;
    }
    let min_scale = a.scale.min(b.scale);
    let shift_a = (a.scale - min_scale) as usize;
    let shift_b = (b.scale - min_scale) as usize;
    if shift_a > 256 || shift_b > 256 {
        return Err(Error::InvalidArgument(
            "decimal arithmetic exponent spread exceeds 256 digits",
        ));
    }
    let da = scale_digits(&a.digits, shift_a);
    let db = scale_digits(&b.digits, shift_b);

    let (res_neg, res_digits) = if a.negative == b.negative {
        (a.negative, add_unsigned(&da, &db))
    } else {
        match cmp_unsigned(&da, &db) {
            Ordering::Equal => return Ok("0".to_owned()),
            Ordering::Greater => (a.negative, sub_unsigned(&da, &db)),
            Ordering::Less => (b.negative, sub_unsigned(&db, &da)),
        }
    };
    format_scaled_decimal(res_neg, &res_digits, min_scale)
}

fn scale_digits(digits: &[u8], trailing_zeros: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(digits.len() + trailing_zeros);
    out.extend_from_slice(digits);
    out.resize(digits.len() + trailing_zeros, 0);
    strip_leading_zeros(out)
}

fn strip_leading_zeros(mut digits: Vec<u8>) -> Vec<u8> {
    let first = digits.iter().position(|&d| d != 0).unwrap_or(digits.len());
    digits.drain(..first);
    digits
}

fn cmp_unsigned(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn add_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let max_len = a.len().max(b.len());
    let mut out = Vec::with_capacity(max_len + 1);
    let mut carry = 0u8;
    for i in 0..max_len {
        let da = if i < a.len() { a[a.len() - 1 - i] } else { 0 };
        let db = if i < b.len() { b[b.len() - 1 - i] } else { 0 };
        let sum = da + db + carry;
        out.push(sum % 10);
        carry = sum / 10;
    }
    if carry > 0 {
        out.push(carry);
    }
    out.reverse();
    strip_leading_zeros(out)
}

fn sub_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i8;
    for i in 0..a.len() {
        let da = a[a.len() - 1 - i] as i8;
        let db = if i < b.len() {
            b[b.len() - 1 - i] as i8
        } else {
            0
        };
        let mut diff = da - db - borrow;
        if diff < 0 {
            diff += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u8);
    }
    out.reverse();
    strip_leading_zeros(out)
}

fn format_scaled_decimal(negative: bool, digits: &[u8], mut scale: i32) -> Result<String> {
    if digits.is_empty() {
        return Ok("0".to_owned());
    }
    let mut end = digits.len();
    while end > 0 && digits[end - 1] == 0 {
        end -= 1;
        scale += 1;
    }
    let trimmed = &digits[..end];
    let ascii: String = trimmed.iter().map(|&d| (b'0' + d) as char).collect();
    let sign = if negative { "-" } else { "" };

    let out = if scale == 0 {
        format!("{sign}{ascii}")
    } else if scale > 0 && (scale as usize) <= 16 {
        format!("{sign}{ascii}{}", "0".repeat(scale as usize))
    } else if scale < 0 && ((-scale) as usize) < ascii.len() {
        let split = ascii.len() - ((-scale) as usize);
        format!("{sign}{}.{}", &ascii[..split], &ascii[split..])
    } else if scale < 0 && ((-scale) as usize) <= 32 {
        let zeros = "0".repeat((-scale) as usize - ascii.len());
        format!("{sign}0.{zeros}{ascii}")
    } else {
        format!("{sign}{ascii}e{scale}")
    };

    if out.len() > MAX_NUMBER_STR_BYTES {
        return Err(Error::InvalidArgument(
            "arithmetic result exceeds max number string length",
        ));
    }
    let mut check = Vec::new();
    encode_canonical_number(&out, &mut check)?;
    Ok(out)
}
