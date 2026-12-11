//! Zero-copy condition/filter evaluation and canonical attribute comparison.

pub use super::key_condition::extract_key_condition;
pub use super::projection::{apply_projection, apply_projection_refs};

use super::ast::{AttrPath, Comparator, ConditionNode, Operand, PathSegment};
use contracts::table::{AttributeValue, Item, cmp_number_str};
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
        ConditionNode::AttrType { path, kind } => eval_attr_type(path, kind, item, values),
        ConditionNode::BeginsWith { path, prefix } => eval_begins_with(path, prefix, item, values),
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
            eval_between(operand, low, high, item, values)
        }
        ConditionNode::In { operand, list } => eval_in(operand, list, item, values),
    }
}

fn eval_attr_type(
    path: &AttrPath,
    kind: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let Some(val) = resolve_path(item, path) else {
        return Ok(false);
    };
    let Some(expected) = resolve_operand(kind, item, values) else {
        return Ok(false);
    };
    let AttributeValue::S(type_code) = expected.as_ref() else {
        return Err(Error::InvalidArgument(
            "attribute_type second argument must be a string type code".into(),
        ));
    };
    Ok(matches_attr_type(val, type_code))
}

fn eval_begins_with(
    path: &AttrPath,
    prefix: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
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

fn eval_between(
    operand: &Operand,
    low: &Operand,
    high: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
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

fn eval_in(
    operand: &Operand,
    list: &[Operand],
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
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
    match lhs {
        AttributeValue::S(a) => Ok(matches!(rhs, AttributeValue::S(b) if a == b)),
        AttributeValue::N(a) => match rhs {
            AttributeValue::N(b) => Ok(cmp_number_str(a, b)? == Ordering::Equal),
            _ => Ok(false),
        },
        AttributeValue::B(a) => Ok(matches!(rhs, AttributeValue::B(b) if a == b)),
        AttributeValue::Bool(a) => Ok(matches!(rhs, AttributeValue::Bool(b) if a == b)),
        AttributeValue::Null => Ok(matches!(rhs, AttributeValue::Null)),
        AttributeValue::L(a) => {
            let AttributeValue::L(b) = rhs else {
                return Ok(false);
            };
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
        AttributeValue::M(a) => {
            let AttributeValue::M(b) = rhs else {
                return Ok(false);
            };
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
        AttributeValue::Ss(a) => Ok(matches!(
            rhs,
            AttributeValue::Ss(b) if a.len() == b.len() && a.iter().all(|x| b.contains(x))
        )),
        AttributeValue::Bs(a) => Ok(matches!(
            rhs,
            AttributeValue::Bs(b) if a.len() == b.len() && a.iter().all(|x| b.contains(x))
        )),
        AttributeValue::Ns(a) => {
            let AttributeValue::Ns(b) = rhs else {
                return Ok(false);
            };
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
        AttributeValue::V(a) => Ok(matches!(rhs, AttributeValue::V(b) if a == b)),
        AttributeValue::SparseVector(a) => {
            Ok(matches!(rhs, AttributeValue::SparseVector(b) if a == b))
        }
        AttributeValue::MultiVector(a) => {
            Ok(matches!(rhs, AttributeValue::MultiVector(b) if a == b))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::attr_eq;
    use crate::expr::{CompiledCondition, CompiledFilter};
    use contracts::table::{AttributeValue as Av, ConditionExpr, FilterExpr, Item};
    use std::collections::BTreeMap;

    fn eval_both(expression: &str, item: &Item, values: BTreeMap<String, Av>) -> bool {
        let cond = ConditionExpr {
            expression: expression.into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: values.clone(),
        };
        let cond_res = CompiledCondition::compile(&cond)
            .unwrap()
            .eval(item)
            .unwrap();
        let filt = FilterExpr {
            expression: expression.into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: values,
        };
        let filt_res = CompiledFilter::compile(&filt).unwrap().eval(item).unwrap();
        assert_eq!(
            cond_res, filt_res,
            "condition/filter diverged: {expression}"
        );
        cond_res
    }

    fn all_variant_pairs() -> Vec<(&'static str, Av, Av, Av)> {
        let sv = |t: &[(u32, f32)]| Av::SparseVector(t.to_vec());
        let mv = |rows: &[&[f32]]| Av::MultiVector(rows.iter().map(|r| r.to_vec()).collect());
        let map_with = |sv_val: Av| {
            Av::M(BTreeMap::from([
                ("sv".into(), sv_val),
                ("mv".into(), mv(&[&[0.1, 0.2], &[0.3, 0.4]])),
                ("v".into(), Av::V(vec![1.0, -1.0])),
            ]))
        };
        vec![
            ("S", Av::S("a".into()), Av::S("a".into()), Av::S("b".into())),
            (
                "N",
                Av::N("10.50".into()),
                Av::N("10.5".into()),
                Av::N("10.51".into()),
            ),
            ("B", Av::B(vec![1, 2]), Av::B(vec![1, 2]), Av::B(vec![1, 3])),
            ("Bool", Av::Bool(true), Av::Bool(true), Av::Bool(false)),
            ("Null", Av::Null, Av::Null, Av::Bool(false)),
            (
                "Ss",
                Av::Ss(vec!["a".into(), "b".into()]),
                Av::Ss(vec!["b".into(), "a".into()]),
                Av::Ss(vec!["a".into(), "c".into()]),
            ),
            (
                "Ns",
                Av::Ns(vec!["1".into(), "2.50".into()]),
                Av::Ns(vec!["2.5".into(), "1.0".into()]),
                Av::Ns(vec!["1".into(), "3.5".into()]),
            ),
            (
                "Bs",
                Av::Bs(vec![vec![1], vec![2]]),
                Av::Bs(vec![vec![2], vec![1]]),
                Av::Bs(vec![vec![1], vec![3]]),
            ),
            (
                "V",
                Av::V(vec![0.5, -0.25, 1.0]),
                Av::V(vec![0.5, -0.25, 1.0]),
                Av::V(vec![0.5, -0.25, 2.0]),
            ),
            (
                "SparseVector",
                sv(&[(1, 0.5), (42, 1.25)]),
                sv(&[(1, 0.5), (42, 1.25)]),
                sv(&[(1, 0.5), (42, 1.5)]),
            ),
            (
                "MultiVector",
                mv(&[&[0.5, -0.25], &[1.0, 0.0]]),
                mv(&[&[0.5, -0.25], &[1.0, 0.0]]),
                mv(&[&[0.5, -0.25], &[1.0, 0.5]]),
            ),
            (
                "L",
                Av::L(vec![
                    sv(&[(3, 0.75)]),
                    mv(&[&[1.0, 2.0]]),
                    Av::N("7.0".into()),
                ]),
                Av::L(vec![
                    sv(&[(3, 0.75)]),
                    mv(&[&[1.0, 2.0]]),
                    Av::N("7".into()),
                ]),
                Av::L(vec![
                    sv(&[(3, 0.75)]),
                    mv(&[&[1.0, 3.0]]),
                    Av::N("7".into()),
                ]),
            ),
            (
                "M",
                map_with(sv(&[(2, 0.25), (9, 2.0)])),
                map_with(sv(&[(2, 0.25), (9, 2.0)])),
                map_with(sv(&[(2, 0.25), (10, 2.0)])),
            ),
        ]
    }

    #[test]
    fn attr_eq_and_expr_operators_cover_all_attribute_value_variants() {
        let cases = all_variant_pairs();
        for (name, val, same, diff) in &cases {
            val.validate().unwrap_or_else(|e| panic!("{name} val: {e}"));
            same.validate()
                .unwrap_or_else(|e| panic!("{name} same: {e}"));
            diff.validate()
                .unwrap_or_else(|e| panic!("{name} diff: {e}"));

            assert!(attr_eq(val, same).unwrap(), "{name}: identical must equal");
            assert!(!attr_eq(val, diff).unwrap(), "{name}: distinct must differ");

            let item = BTreeMap::from([("attr".into(), val.clone())]);
            let values = BTreeMap::from([
                (":same".into(), same.clone()),
                (":diff".into(), diff.clone()),
                (":other".into(), Av::S("__sentinel__".into())),
            ]);

            assert!(eval_both("attr = :same", &item, values.clone()), "{name} =");
            assert!(
                !eval_both("attr = :diff", &item, values.clone()),
                "{name} = diff"
            );
            assert!(
                !eval_both("attr <> :same", &item, values.clone()),
                "{name} <> same"
            );
            assert!(
                eval_both("attr <> :diff", &item, values.clone()),
                "{name} <> diff"
            );
            assert!(
                eval_both("attr IN (:other, :diff, :same)", &item, values.clone()),
                "{name} IN hit"
            );
            assert!(
                !eval_both("attr IN (:other, :diff)", &item, values),
                "{name} IN miss"
            );
        }

        // Cross-variant comparisons must never compare equal.
        for (i, (lhs_name, lhs, _, _)) in cases.iter().enumerate() {
            for (j, (rhs_name, rhs, _, _)) in cases.iter().enumerate() {
                if i != j {
                    assert!(
                        !attr_eq(lhs, rhs).unwrap(),
                        "cross-variant {lhs_name} == {rhs_name} must be false"
                    );
                }
            }
        }
    }

    #[test]
    fn sparse_and_multi_vector_boundaries_and_nested_structures() {
        let sv_empty = Av::SparseVector(vec![]);
        let sv_one = Av::SparseVector(vec![(0, 1.0)]);
        let sv_diff_term = Av::SparseVector(vec![(1, 1.0)]);
        let sv_diff_weight = Av::SparseVector(vec![(0, 2.0)]);
        let sv_longer = Av::SparseVector(vec![(0, 1.0), (5, 0.5)]);
        assert!(attr_eq(&sv_empty, &Av::SparseVector(vec![])).unwrap());
        assert!(!attr_eq(&sv_empty, &sv_one).unwrap());
        assert!(!attr_eq(&sv_one, &sv_diff_term).unwrap());
        assert!(!attr_eq(&sv_one, &sv_diff_weight).unwrap());
        assert!(!attr_eq(&sv_one, &sv_longer).unwrap());

        let mv_base = Av::MultiVector(vec![vec![0.5, -0.25], vec![1.0, 0.0]]);
        let mv_reordered = Av::MultiVector(vec![vec![1.0, 0.0], vec![0.5, -0.25]]);
        let mv_fewer = Av::MultiVector(vec![vec![0.5, -0.25]]);
        let mv_wider = Av::MultiVector(vec![vec![0.5, -0.25, 0.0], vec![1.0, 0.0, 0.0]]);
        assert!(!attr_eq(&mv_base, &mv_reordered).unwrap());
        assert!(!attr_eq(&mv_base, &mv_fewer).unwrap());
        assert!(!attr_eq(&mv_base, &mv_wider).unwrap());

        let wrap = |sv: &Av, mv: &Av| {
            Av::M(BTreeMap::from([(
                "entries".into(),
                Av::L(vec![Av::M(BTreeMap::from([
                    ("sv".into(), sv.clone()),
                    ("mv".into(), mv.clone()),
                ]))]),
            )]))
        };
        let doc_same = wrap(&sv_longer, &mv_base);
        let doc_diff_sv = wrap(&sv_one, &mv_base);
        let doc_diff_mv = wrap(&sv_longer, &mv_reordered);

        let item = BTreeMap::from([
            ("doc".into(), doc_same.clone()),
            (
                "vec_list".into(),
                Av::L(vec![sv_longer.clone(), mv_base.clone()]),
            ),
        ]);
        let values = BTreeMap::from([
            (":same_doc".into(), doc_same),
            (":diff_sv".into(), doc_diff_sv),
            (":diff_mv".into(), doc_diff_mv),
            (":sv_hit".into(), sv_longer),
            (":sv_miss".into(), sv_diff_term),
            (":mv_hit".into(), mv_base),
            (":mv_miss".into(), mv_reordered),
        ]);

        assert!(eval_both("doc = :same_doc", &item, values.clone()));
        assert!(!eval_both("doc <> :same_doc", &item, values.clone()));
        assert!(!eval_both("doc = :diff_sv", &item, values.clone()));
        assert!(eval_both("doc <> :diff_sv", &item, values.clone()));
        assert!(!eval_both("doc = :diff_mv", &item, values.clone()));
        assert!(eval_both("doc <> :diff_mv", &item, values.clone()));
        assert!(eval_both(
            "doc IN (:diff_sv, :diff_mv, :same_doc)",
            &item,
            values.clone()
        ));
        assert!(!eval_both(
            "doc IN (:diff_sv, :diff_mv)",
            &item,
            values.clone()
        ));
        assert!(eval_both(
            "contains(vec_list, :sv_hit)",
            &item,
            values.clone()
        ));
        assert!(!eval_both(
            "contains(vec_list, :sv_miss)",
            &item,
            values.clone()
        ));
        assert!(eval_both(
            "contains(vec_list, :mv_hit)",
            &item,
            values.clone()
        ));
        assert!(!eval_both("contains(vec_list, :mv_miss)", &item, values));
    }
}
