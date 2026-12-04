//! Key-condition AST validation and `(pk, optional sk)` extraction for table & index queries.

use super::ast::{
    AttrPath, Comparator, ConditionNode, Operand, ParsedKeyCondition, PathSegment, SortKeyCondition,
};
use contracts::table::{AttributeType, AttributeValue, KeyAttribute, KeyScalar, KeySchema};
use model::{Error, Result};
use std::{cmp::Ordering, collections::BTreeMap};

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
            "key condition supports at most one partition key and one sort key predicate".into(),
        ));
    }
    let mut pk: Option<KeyScalar> = None;
    let mut sk: Option<SortKeyCondition> = None;

    for clause in clauses {
        if let Some(pk_val) = try_extract_pk(clause, values, &schema.partition_key)? {
            if pk.is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate partition key condition in key condition expression".into(),
                ));
            }
            pk = Some(pk_val);
            continue;
        }
        let sk_attr = schema.sort_key.as_ref().ok_or(Error::InvalidArgument(
            "key condition references sort key on a table without a sort key".into(),
        ))?;
        if sk.is_some() {
            return Err(Error::InvalidArgument(
                "duplicate sort key condition in key condition expression".into(),
            ));
        }
        sk = Some(extract_sk(clause, values, sk_attr)?);
    }

    let pk = pk.ok_or(Error::InvalidArgument(
        "key condition must include partition key equality predicate".into(),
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
            "OR and NOT are not allowed in key condition expression".into(),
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

fn resolve_key_scalar(
    values: &BTreeMap<String, AttributeValue>,
    val_name: &str,
    kind: AttributeType,
) -> Result<KeyScalar> {
    values
        .get(val_name)
        .ok_or(Error::InvalidArgument(
            "missing expression attribute value".into(),
        ))?
        .as_key_scalar(kind)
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
            "partition key in key condition only supports '='".into(),
        ));
    }
    let attr_val = values.get(val_name).ok_or(Error::InvalidArgument(
        "expression attribute value not found".into(),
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
            extract_sk_compare(lhs, *op, rhs, values, sk_attr)
        }
        ConditionNode::Between { operand, low, high } => {
            extract_sk_between(operand, low, high, values, sk_attr)
        }
        ConditionNode::BeginsWith { path, prefix } => {
            extract_sk_begins_with(path, prefix, values, sk_attr)
        }
        _ => Err(Error::InvalidArgument(
            "unsupported operator in key condition expression".into(),
        )),
    }
}

fn extract_sk_compare(
    lhs: &Operand,
    op: Comparator,
    rhs: &Operand,
    values: &BTreeMap<String, AttributeValue>,
    sk_attr: &KeyAttribute,
) -> Result<SortKeyCondition> {
    let (eff_op, val_name) = match (lhs, rhs) {
        (Operand::Path(p), Operand::Value(v)) if single_top_attr(p) == Some(&sk_attr.name) => {
            (op, v)
        }
        (Operand::Value(v), Operand::Path(p)) if single_top_attr(p) == Some(&sk_attr.name) => {
            (op.flip(), v)
        }
        _ => {
            return Err(Error::InvalidArgument(
                "key condition references non-key attribute".into(),
            ));
        }
    };
    let scalar = resolve_key_scalar(values, val_name, sk_attr.kind)?;
    match eff_op {
        Comparator::Eq => Ok(SortKeyCondition::Eq(scalar)),
        Comparator::Lt => Ok(SortKeyCondition::Lt(scalar)),
        Comparator::Le => Ok(SortKeyCondition::Le(scalar)),
        Comparator::Gt => Ok(SortKeyCondition::Gt(scalar)),
        Comparator::Ge => Ok(SortKeyCondition::Ge(scalar)),
        Comparator::Ne => Err(Error::InvalidArgument(
            "'<>' is not supported in key condition expression".into(),
        )),
    }
}

fn extract_sk_between(
    operand: &Operand,
    low: &Operand,
    high: &Operand,
    values: &BTreeMap<String, AttributeValue>,
    sk_attr: &KeyAttribute,
) -> Result<SortKeyCondition> {
    let Operand::Path(p) = operand else {
        return Err(Error::InvalidArgument(
            "BETWEEN in key condition requires sort key".into(),
        ));
    };
    if single_top_attr(p) != Some(&sk_attr.name) {
        return Err(Error::InvalidArgument(
            "BETWEEN in key condition must target sort key".into(),
        ));
    }
    let (Operand::Value(lo_name), Operand::Value(hi_name)) = (low, high) else {
        return Err(Error::InvalidArgument(
            "BETWEEN bounds in key condition must be attribute values".into(),
        ));
    };
    let low = resolve_key_scalar(values, lo_name, sk_attr.kind)?;
    let high = resolve_key_scalar(values, hi_name, sk_attr.kind)?;
    if low.cmp_canonical(&high)? == Ordering::Greater {
        return Err(Error::InvalidArgument(
            "BETWEEN lower bound exceeds upper bound".into(),
        ));
    }
    Ok(SortKeyCondition::Between { low, high })
}

fn extract_sk_begins_with(
    path: &AttrPath,
    prefix: &Operand,
    values: &BTreeMap<String, AttributeValue>,
    sk_attr: &KeyAttribute,
) -> Result<SortKeyCondition> {
    if single_top_attr(path) != Some(&sk_attr.name) {
        return Err(Error::InvalidArgument(
            "begins_with in key condition must target sort key".into(),
        ));
    }
    if !matches!(sk_attr.kind, AttributeType::String | AttributeType::Binary) {
        return Err(Error::InvalidArgument(
            "begins_with is only valid for String or Binary sort keys".into(),
        ));
    }
    let Operand::Value(v_name) = prefix else {
        return Err(Error::InvalidArgument(
            "begins_with prefix must be an attribute value".into(),
        ));
    };
    let scalar = resolve_key_scalar(values, v_name, sk_attr.kind)?;
    Ok(SortKeyCondition::BeginsWith(scalar))
}
