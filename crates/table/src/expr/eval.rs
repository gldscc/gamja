//! Zero-copy condition/filter evaluation, projection, and key-condition extraction.

use super::ast::{
    AttrPath, Comparator, ConditionNode, Operand, ParsedKeyCondition, PathSegment, SortKeyCondition,
};
use contracts::table::{
    AttributeType, AttributeValue, Item, KeyAttribute, KeyScalar, KeySchema, cmp_number_str,
};
use model::{Error, Result};
use std::{borrow::Cow, cmp::Ordering, collections::BTreeMap};

/// Resolves a document path inside `item` by borrowing without cloning.
pub fn resolve_path<'a>(item: &'a Item, path: &AttrPath) -> Option<&'a AttributeValue> {
    let mut segs = path.0.iter();
    let PathSegment::Attr(first) = segs.next()? else {
        return None;
    };
    let mut cur = item.get(first)?;
    for seg in segs {
        cur = match (cur, seg) {
            (AttributeValue::M(map), PathSegment::Attr(name)) => map.get(name)?,
            (AttributeValue::L(list), PathSegment::Index(idx)) => list.get(*idx)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Evaluates a compiled condition or filter AST against `item` without cloning attributes.
pub fn eval_condition(
    node: &ConditionNode,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    match node {
        ConditionNode::And(lhs, rhs) => {
            Ok(eval_condition(lhs, item, values)? && eval_condition(rhs, item, values)?)
        }
        ConditionNode::Or(lhs, rhs) => {
            Ok(eval_condition(lhs, item, values)? || eval_condition(rhs, item, values)?)
        }
        ConditionNode::Not(inner) => Ok(!eval_condition(inner, item, values)?),
        ConditionNode::AttrExists(path) => Ok(resolve_path(item, path).is_some()),
        ConditionNode::AttrNotExists(path) => Ok(resolve_path(item, path).is_none()),
        ConditionNode::AttrType { path, kind } => {
            let Some(val) = resolve_path(item, path) else {
                return Ok(false);
            };
            let Some(expected) = resolve_operand(kind, item, values) else {
                return Ok(false);
            };
            let AttributeValue::S(type_code) = expected.as_ref() else {
                return Err(Error::InvalidArgument(
                    "attribute_type second argument must be a string type code",
                ));
            };
            Ok(matches_attr_type(val, type_code))
        }
        ConditionNode::BeginsWith { path, prefix } => {
            let (Some(val), Some(pfx)) = (
                resolve_path(item, path),
                resolve_operand(prefix, item, values),
            ) else {
                return Ok(false);
            };
            Ok(match (val, pfx.as_ref()) {
                (AttributeValue::S(s), AttributeValue::S(p)) => s.starts_with(p.as_str()),
                (AttributeValue::B(b), AttributeValue::B(p)) => b.starts_with(p.as_slice()),
                _ => false,
            })
        }
        ConditionNode::Contains { path, operand } => {
            let (Some(val), Some(target)) = (
                resolve_path(item, path),
                resolve_operand(operand, item, values),
            ) else {
                return Ok(false);
            };
            eval_contains(val, target.as_ref())
        }
        ConditionNode::Compare { lhs, op, rhs } => {
            let (Some(l), Some(r)) = (
                resolve_operand(lhs, item, values),
                resolve_operand(rhs, item, values),
            ) else {
                return Ok(false);
            };
            eval_compare(l.as_ref(), *op, r.as_ref())
        }
        ConditionNode::Between { operand, low, high } => {
            let (Some(v), Some(lo), Some(hi)) = (
                resolve_operand(operand, item, values),
                resolve_operand(low, item, values),
                resolve_operand(high, item, values),
            ) else {
                return Ok(false);
            };
            let ge_low = eval_compare(v.as_ref(), Comparator::Ge, lo.as_ref())?;
            let le_high = eval_compare(v.as_ref(), Comparator::Le, hi.as_ref())?;
            Ok(ge_low && le_high)
        }
        ConditionNode::In { operand, list } => {
            let Some(lhs) = resolve_operand(operand, item, values) else {
                return Ok(false);
            };
            for candidate in list {
                if let Some(rhs) = resolve_operand(candidate, item, values)
                    && attr_eq(lhs.as_ref(), rhs.as_ref())?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn resolve_operand<'a>(
    operand: &'a Operand,
    item: &'a Item,
    values: &'a BTreeMap<String, AttributeValue>,
) -> Option<Cow<'a, AttributeValue>> {
    match operand {
        Operand::Path(path) => resolve_path(item, path).map(Cow::Borrowed),
        Operand::Value(name) => values.get(name).map(Cow::Borrowed),
        Operand::Size(path) => {
            let val = resolve_path(item, path)?;
            let sz = attr_size(val)?;
            Some(Cow::Owned(AttributeValue::N(sz.to_string())))
        }
    }
}

fn attr_size(val: &AttributeValue) -> Option<usize> {
    match val {
        AttributeValue::S(s) => Some(s.len()),
        AttributeValue::B(b) => Some(b.len()),
        AttributeValue::L(l) => Some(l.len()),
        AttributeValue::M(m) => Some(m.len()),
        AttributeValue::Ss(s) => Some(s.len()),
        AttributeValue::Ns(s) => Some(s.len()),
        AttributeValue::Bs(s) => Some(s.len()),
        AttributeValue::V(v) => Some(v.len()),
        AttributeValue::SparseVector(sv) => Some(sv.len()),
        AttributeValue::MultiVector(mv) => Some(mv.len()),
        AttributeValue::N(_) | AttributeValue::Bool(_) | AttributeValue::Null => None,
    }
}

fn matches_attr_type(val: &AttributeValue, code: &str) -> bool {
    matches!(
        (val, code),
        (AttributeValue::S(_), "S")
            | (AttributeValue::N(_), "N")
            | (AttributeValue::B(_), "B")
            | (AttributeValue::Bool(_), "BOOL")
            | (AttributeValue::Null, "NULL")
            | (AttributeValue::L(_), "L")
            | (AttributeValue::M(_), "M")
            | (AttributeValue::Ss(_), "SS")
            | (AttributeValue::Ns(_), "NS")
            | (AttributeValue::Bs(_), "BS")
            | (AttributeValue::V(_), "V")
            | (AttributeValue::SparseVector(_), "SV")
            | (AttributeValue::MultiVector(_), "MV")
    )
}

fn eval_contains(container: &AttributeValue, target: &AttributeValue) -> Result<bool> {
    match (container, target) {
        (AttributeValue::S(s), AttributeValue::S(sub)) => Ok(s.contains(sub.as_str())),
        (AttributeValue::Ss(set), AttributeValue::S(elem)) => Ok(set.iter().any(|x| x == elem)),
        (AttributeValue::Bs(set), AttributeValue::B(elem)) => Ok(set.iter().any(|x| x == elem)),
        (AttributeValue::Ns(set), AttributeValue::N(elem)) => {
            for candidate in set {
                if cmp_number_str(candidate, elem)? == Ordering::Equal {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        (AttributeValue::L(list), other) => {
            for elem in list {
                if attr_eq(elem, other)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn eval_compare(lhs: &AttributeValue, op: Comparator, rhs: &AttributeValue) -> Result<bool> {
    match op {
        Comparator::Eq => attr_eq(lhs, rhs),
        Comparator::Ne => Ok(!attr_eq(lhs, rhs)?),
        Comparator::Lt | Comparator::Le | Comparator::Gt | Comparator::Ge => {
            let Some(ord) = scalar_cmp(lhs, rhs)? else {
                return Ok(false);
            };
            Ok(match op {
                Comparator::Lt => ord == Ordering::Less,
                Comparator::Le => ord != Ordering::Greater,
                Comparator::Gt => ord == Ordering::Greater,
                Comparator::Ge => ord != Ordering::Less,
                Comparator::Eq | Comparator::Ne => unreachable!(),
            })
        }
    }
}

fn scalar_cmp(lhs: &AttributeValue, rhs: &AttributeValue) -> Result<Option<Ordering>> {
    match (lhs, rhs) {
        (AttributeValue::S(a), AttributeValue::S(b)) => Ok(Some(a.cmp(b))),
        (AttributeValue::N(a), AttributeValue::N(b)) => Ok(Some(cmp_number_str(a, b)?)),
        (AttributeValue::B(a), AttributeValue::B(b)) => Ok(Some(a.cmp(b))),
        _ => Ok(None),
    }
}

/// Canonical structural equality for two `AttributeValue`s (numeric equality for `N` and `Ns`).
pub fn attr_eq(lhs: &AttributeValue, rhs: &AttributeValue) -> Result<bool> {
    match (lhs, rhs) {
        (AttributeValue::S(a), AttributeValue::S(b)) => Ok(a == b),
        (AttributeValue::N(a), AttributeValue::N(b)) => {
            Ok(cmp_number_str(a, b)? == Ordering::Equal)
        }
        (AttributeValue::B(a), AttributeValue::B(b)) => Ok(a == b),
        (AttributeValue::Bool(a), AttributeValue::Bool(b)) => Ok(a == b),
        (AttributeValue::Null, AttributeValue::Null) => Ok(true),
        (AttributeValue::L(a), AttributeValue::L(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (x, y) in a.iter().zip(b.iter()) {
                if !attr_eq(x, y)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (AttributeValue::M(a), AttributeValue::M(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (k, v) in a {
                let Some(rv) = b.get(k) else {
                    return Ok(false);
                };
                if !attr_eq(v, rv)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (AttributeValue::Ss(a), AttributeValue::Ss(b)) => {
            Ok(a.len() == b.len() && a.iter().all(|x| b.contains(x)))
        }
        (AttributeValue::Bs(a), AttributeValue::Bs(b)) => {
            Ok(a.len() == b.len() && a.iter().all(|x| b.contains(x)))
        }
        (AttributeValue::Ns(a), AttributeValue::Ns(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for x in a {
                let mut found = false;
                for y in b {
                    if cmp_number_str(x, y)? == Ordering::Equal {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (AttributeValue::V(a), AttributeValue::V(b)) => Ok(a == b),
        _ => Ok(false),
    }
}

/// Validates and extracts `(pk, optional sk)` conditions from a parsed `KeyCondition` AST.
pub fn extract_key_condition(
    node: &ConditionNode,
    values: &BTreeMap<String, AttributeValue>,
    schema: &KeySchema,
) -> Result<ParsedKeyCondition> {
    let mut clauses = Vec::new();
    collect_and_clauses(node, &mut clauses)?;
    if clauses.len() > 2 {
        return Err(Error::InvalidArgument(
            "key condition supports at most one partition key and one sort key predicate",
        ));
    }
    let mut pk: Option<KeyScalar> = None;
    let mut sk: Option<SortKeyCondition> = None;

    for clause in clauses {
        if let Some(pk_val) = try_extract_pk(clause, values, &schema.partition_key)? {
            if pk.is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate partition key condition in key condition expression",
                ));
            }
            pk = Some(pk_val);
            continue;
        }
        let sk_attr = schema.sort_key.as_ref().ok_or(Error::InvalidArgument(
            "key condition references sort key on a table without a sort key",
        ))?;
        if sk.is_some() {
            return Err(Error::InvalidArgument(
                "duplicate sort key condition in key condition expression",
            ));
        }
        sk = Some(extract_sk(clause, values, sk_attr)?);
    }

    let pk = pk.ok_or(Error::InvalidArgument(
        "key condition must include partition key equality predicate",
    ))?;
    Ok(ParsedKeyCondition { pk, sk })
}

fn collect_and_clauses<'a>(
    node: &'a ConditionNode,
    out: &mut Vec<&'a ConditionNode>,
) -> Result<()> {
    match node {
        ConditionNode::And(lhs, rhs) => {
            collect_and_clauses(lhs, out)?;
            collect_and_clauses(rhs, out)
        }
        ConditionNode::Or(_, _) | ConditionNode::Not(_) => Err(Error::InvalidArgument(
            "OR and NOT are not allowed in key condition expression",
        )),
        other => {
            out.push(other);
            Ok(())
        }
    }
}

fn single_top_attr(path: &AttrPath) -> Option<&str> {
    match path.0.as_slice() {
        [PathSegment::Attr(name)] => Some(name.as_str()),
        _ => None,
    }
}

fn try_extract_pk(
    node: &ConditionNode,
    values: &BTreeMap<String, AttributeValue>,
    pk_attr: &KeyAttribute,
) -> Result<Option<KeyScalar>> {
    let ConditionNode::Compare { lhs, op, rhs } = node else {
        return Ok(None);
    };
    let val_name = match (lhs, rhs) {
        (Operand::Path(p), Operand::Value(v)) if single_top_attr(p) == Some(&pk_attr.name) => v,
        (Operand::Value(v), Operand::Path(p)) if single_top_attr(p) == Some(&pk_attr.name) => v,
        _ => return Ok(None),
    };
    if *op != Comparator::Eq {
        return Err(Error::InvalidArgument(
            "partition key in key condition only supports '='",
        ));
    }
    let attr_val = values.get(val_name).ok_or(Error::InvalidArgument(
        "expression attribute value not found",
    ))?;
    Ok(Some(attr_val.as_key_scalar(pk_attr.kind)?))
}

fn extract_sk(
    node: &ConditionNode,
    values: &BTreeMap<String, AttributeValue>,
    sk_attr: &KeyAttribute,
) -> Result<SortKeyCondition> {
    match node {
        ConditionNode::Compare { lhs, op, rhs } => {
            let (eff_op, val_name) = match (lhs, rhs) {
                (Operand::Path(p), Operand::Value(v))
                    if single_top_attr(p) == Some(&sk_attr.name) =>
                {
                    (*op, v)
                }
                (Operand::Value(v), Operand::Path(p))
                    if single_top_attr(p) == Some(&sk_attr.name) =>
                {
                    (op.flip(), v)
                }
                _ => {
                    return Err(Error::InvalidArgument(
                        "key condition references non-key attribute",
                    ));
                }
            };
            let scalar = values
                .get(val_name)
                .ok_or(Error::InvalidArgument("missing expression attribute value"))?
                .as_key_scalar(sk_attr.kind)?;
            match eff_op {
                Comparator::Eq => Ok(SortKeyCondition::Eq(scalar)),
                Comparator::Lt => Ok(SortKeyCondition::Lt(scalar)),
                Comparator::Le => Ok(SortKeyCondition::Le(scalar)),
                Comparator::Gt => Ok(SortKeyCondition::Gt(scalar)),
                Comparator::Ge => Ok(SortKeyCondition::Ge(scalar)),
                Comparator::Ne => Err(Error::InvalidArgument(
                    "'<>' is not supported in key condition expression",
                )),
            }
        }
        ConditionNode::Between { operand, low, high } => {
            let Operand::Path(p) = operand else {
                return Err(Error::InvalidArgument(
                    "BETWEEN in key condition requires sort key",
                ));
            };
            if single_top_attr(p) != Some(&sk_attr.name) {
                return Err(Error::InvalidArgument(
                    "BETWEEN in key condition must target sort key",
                ));
            }
            let (Operand::Value(lo_name), Operand::Value(hi_name)) = (low, high) else {
                return Err(Error::InvalidArgument(
                    "BETWEEN bounds in key condition must be attribute values",
                ));
            };
            let low = values
                .get(lo_name)
                .ok_or(Error::InvalidArgument("missing expression attribute value"))?
                .as_key_scalar(sk_attr.kind)?;
            let high = values
                .get(hi_name)
                .ok_or(Error::InvalidArgument("missing expression attribute value"))?
                .as_key_scalar(sk_attr.kind)?;
            if low.cmp_canonical(&high)? == Ordering::Greater {
                return Err(Error::InvalidArgument(
                    "BETWEEN lower bound exceeds upper bound",
                ));
            }
            Ok(SortKeyCondition::Between { low, high })
        }
        ConditionNode::BeginsWith { path, prefix } => {
            if single_top_attr(path) != Some(&sk_attr.name) {
                return Err(Error::InvalidArgument(
                    "begins_with in key condition must target sort key",
                ));
            }
            if !matches!(sk_attr.kind, AttributeType::String | AttributeType::Binary) {
                return Err(Error::InvalidArgument(
                    "begins_with is only valid for String or Binary sort keys",
                ));
            }
            let Operand::Value(v_name) = prefix else {
                return Err(Error::InvalidArgument(
                    "begins_with prefix must be an attribute value",
                ));
            };
            let scalar = values
                .get(v_name)
                .ok_or(Error::InvalidArgument("missing expression attribute value"))?
                .as_key_scalar(sk_attr.kind)?;
            Ok(SortKeyCondition::BeginsWith(scalar))
        }
        _ => Err(Error::InvalidArgument(
            "unsupported operator in key condition expression",
        )),
    }
}

/// Extracts only the projected paths from `item`, preserving map hierarchy and list order.
pub fn apply_projection(item: &Item, paths: &[AttrPath]) -> Result<Item> {
    apply_projection_iter(item, paths.iter())
}

/// Extracts only the projected path references from `item` without cloning `AttrPath` values.
pub fn apply_projection_refs(item: &Item, paths: &[&AttrPath]) -> Result<Item> {
    apply_projection_iter(item, paths.iter().copied())
}

fn apply_projection_iter<'a>(
    item: &Item,
    paths: impl IntoIterator<Item = &'a AttrPath>,
) -> Result<Item> {
    let mut root = BTreeMap::new();
    for path in paths {
        if let Some(val) = resolve_path(item, path) {
            insert_projected_top(&mut root, &path.0, val)?;
        }
    }
    Ok(root
        .into_iter()
        .map(|(k, node)| (k, node.into_attr()))
        .collect())
}

enum ProjectedNode {
    Map(BTreeMap<String, ProjectedNode>),
    List(BTreeMap<usize, ProjectedNode>),
    Leaf(AttributeValue),
}

impl ProjectedNode {
    fn new_container(next: &PathSegment) -> Self {
        match next {
            PathSegment::Attr(_) => Self::Map(BTreeMap::new()),
            PathSegment::Index(_) => Self::List(BTreeMap::new()),
        }
    }

    fn into_attr(self) -> AttributeValue {
        match self {
            Self::Map(m) => {
                AttributeValue::M(m.into_iter().map(|(k, v)| (k, v.into_attr())).collect())
            }
            Self::List(l) => AttributeValue::L(l.into_values().map(Self::into_attr).collect()),
            Self::Leaf(v) => v,
        }
    }
}

fn insert_projected_top(
    target: &mut BTreeMap<String, ProjectedNode>,
    segments: &[PathSegment],
    val: &AttributeValue,
) -> Result<()> {
    let Some((first, rest)) = segments.split_first() else {
        return Ok(());
    };
    let PathSegment::Attr(name) = first else {
        return Err(Error::InvalidArgument(
            "projected path must begin with an attribute name",
        ));
    };
    if rest.is_empty() {
        target.insert(name.clone(), ProjectedNode::Leaf(val.clone()));
        return Ok(());
    }
    let slot = target
        .entry(name.clone())
        .or_insert_with(|| ProjectedNode::new_container(&rest[0]));
    insert_projected_node(slot, rest, val)
}

fn insert_projected_node(
    target: &mut ProjectedNode,
    segments: &[PathSegment],
    val: &AttributeValue,
) -> Result<()> {
    let Some((first, rest)) = segments.split_first() else {
        *target = ProjectedNode::Leaf(val.clone());
        return Ok(());
    };
    match (target, first) {
        (ProjectedNode::Map(map), PathSegment::Attr(name)) => {
            if rest.is_empty() {
                map.insert(name.clone(), ProjectedNode::Leaf(val.clone()));
                Ok(())
            } else {
                let slot = map
                    .entry(name.clone())
                    .or_insert_with(|| ProjectedNode::new_container(&rest[0]));
                insert_projected_node(slot, rest, val)
            }
        }
        (ProjectedNode::List(list), PathSegment::Index(idx)) => {
            if rest.is_empty() {
                list.insert(*idx, ProjectedNode::Leaf(val.clone()));
                Ok(())
            } else {
                let slot = list
                    .entry(*idx)
                    .or_insert_with(|| ProjectedNode::new_container(&rest[0]));
                insert_projected_node(slot, rest, val)
            }
        }
        _ => Err(Error::InvalidArgument(
            "conflicting path types in projection expression",
        )),
    }
}
