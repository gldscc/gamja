//! Atomic `UpdateExpression` execution, exact decimal arithmetic, and `ReturnValues`.

pub use super::decimal::decimal_add;
use super::{
    ast::{AttrPath, PathSegment, UpdatePlan, UpdateValueExpr},
    eval::{apply_projection, apply_projection_refs, resolve_path},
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

    let mutations = plan_mutations(plan, &working, values)?;
    let mut updated = UpdatedPaths::new(return_values);
    mutations.apply_map(&mut working, &mut updated)?;
    validate_item_with_limit(&working, max_item_bytes)?;

    let returned = compute_update_return(return_values, current, &working, plan, &updated)?;
    Ok((working, returned))
}

fn plan_mutations<'a>(
    plan: &'a UpdatePlan,
    preimage: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<MutationTree<'a>> {
    let mut mutations = MutationTree::default();
    // All RHS expressions and ADD/DELETE operations read the same preimage.
    for action in &plan.sets {
        let value = eval_update_value(&action.value, preimage, values)?;
        mutations.insert_path(&action.path.0, Mutation::Set(value))?;
    }
    for action in &plan.adds {
        let delta = values.get(&action.value).ok_or(Error::InvalidArgument(
            "missing :value in ADD action".into(),
        ))?;
        let value = compute_add_value(resolve_path(preimage, &action.path), delta)?;
        mutations.insert_path(&action.path.0, Mutation::Set(value))?;
    }
    for action in &plan.deletes {
        let subset = values.get(&action.value).ok_or(Error::InvalidArgument(
            "missing :value in DELETE action".into(),
        ))?;
        match compute_delete_value(resolve_path(preimage, &action.path), subset)? {
            Some(Some(value)) => mutations.insert_path(&action.path.0, Mutation::Set(value))?,
            Some(None) => mutations.insert_path(&action.path.0, Mutation::Remove)?,
            None => {}
        }
    }
    for path in &plan.removes {
        mutations.insert_path(&path.0, Mutation::Remove)?;
    }
    Ok(mutations)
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
    updated: &UpdatedPaths,
) -> Result<Option<Item>> {
    let projected = match return_values {
        ReturnValues::None => return Ok(None),
        ReturnValues::AllOld => return Ok(old_item.cloned()),
        ReturnValues::AllNew => return Ok(Some(new_item.clone())),
        ReturnValues::UpdatedOld => {
            let Some(old) = old_item else {
                return Ok(None);
            };
            apply_projection_refs(old, &updated_paths(plan))?
        }
        ReturnValues::UpdatedNew => apply_projection(new_item, &updated.resolved)?,
    };
    Ok((!projected.is_empty()).then_some(projected))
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

/// Mutations keyed by their original document paths. Compiled update paths are disjoint.
#[derive(Default)]
struct MutationTree<'a> {
    attrs: BTreeMap<&'a str, Mutation<'a>>,
    indices: BTreeMap<usize, Mutation<'a>>,
}

enum Mutation<'a> {
    Set(AttributeValue),
    Remove,
    Nested(MutationTree<'a>),
}

impl<'a> MutationTree<'a> {
    fn insert_path(&mut self, segments: &'a [PathSegment], mutation: Mutation<'a>) -> Result<()> {
        let removing = matches!(mutation, Mutation::Remove);
        match segments.first() {
            Some(PathSegment::Attr(_)) => self.insert(segments, mutation),
            Some(PathSegment::Index(_)) if removing => {
                return Err(Error::InvalidArgument(
                    "remove path must start with attribute".into(),
                ));
            }
            Some(PathSegment::Index(_)) => {
                return Err(Error::InvalidArgument(
                    "update path must start with attribute".into(),
                ));
            }
            None if !removing => return Err(Error::InvalidArgument("empty update path".into())),
            None => {}
        }
        Ok(())
    }

    fn insert(&mut self, segments: &'a [PathSegment], mutation: Mutation<'a>) {
        let Some((first, rest)) = segments.split_first() else {
            return;
        };
        let slot = match first {
            PathSegment::Attr(name) => self.attrs.entry(name).or_insert_with(Mutation::nested),
            PathSegment::Index(index) => {
                self.indices.entry(*index).or_insert_with(Mutation::nested)
            }
        };
        if rest.is_empty() {
            *slot = mutation;
        } else if let Mutation::Nested(children) = slot {
            children.insert(rest, mutation);
        }
    }

    fn mutations(&self) -> impl Iterator<Item = &Mutation<'a>> {
        self.attrs.values().chain(self.indices.values())
    }

    fn apply_nested(
        self,
        value: Option<&mut AttributeValue>,
        updated: &mut UpdatedPaths,
    ) -> Result<()> {
        match value {
            Some(AttributeValue::M(map)) => self.apply_map(map, updated),
            Some(AttributeValue::L(list)) => self.apply_list(list, updated),
            _ => require_removals(self.mutations()),
        }
    }

    fn apply_map(self, map: &mut Item, updated: &mut UpdatedPaths) -> Result<()> {
        require_removals(self.indices.values())?;
        for (name, mutation) in self.attrs {
            match mutation {
                Mutation::Set(value) => {
                    if let Some(slot) = map.get_mut(name) {
                        *slot = value;
                    } else {
                        map.insert(name.to_owned(), value);
                    }
                    updated.record(|| PathSegment::Attr(name.to_owned()));
                }
                Mutation::Remove => {
                    map.remove(name);
                }
                Mutation::Nested(children) => {
                    updated.at(
                        || PathSegment::Attr(name.to_owned()),
                        |updated| children.apply_nested(map.get_mut(name), updated),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn apply_list(self, list: &mut Vec<AttributeValue>, updated: &mut UpdatedPaths) -> Result<()> {
        require_removals(self.attrs.values())?;
        let original_len = list.len();
        let mut removed = Vec::new();
        for (index, mutation) in self.indices {
            let existing = index < original_len;
            // Appends are ordered by requested index. Removals shift the final paths,
            // but compaction waits until all original elements have been visited.
            let final_index = if existing { index } else { list.len() } - removed.len();
            match mutation {
                Mutation::Set(value) => {
                    if existing {
                        list[index] = value;
                    } else {
                        list.push(value);
                    }
                    updated.record(|| PathSegment::Index(final_index));
                }
                Mutation::Remove => {
                    if existing {
                        removed.push(index);
                    }
                }
                Mutation::Nested(children) => {
                    if !existing && children.mutations().any(Mutation::writes_value) {
                        return Err(Error::InvalidArgument(
                            "list index out of bounds in update path".into(),
                        ));
                    }
                    if existing {
                        updated.at(
                            || PathSegment::Index(final_index),
                            |updated| children.apply_nested(list.get_mut(index), updated),
                        )?;
                    }
                }
            }
        }
        if !removed.is_empty() {
            let mut removed = removed.into_iter().peekable();
            let mut index = 0;
            list.retain(|_| {
                let keep = removed.next_if_eq(&index).is_none();
                index += 1;
                keep
            });
        }
        Ok(())
    }
}

impl Mutation<'_> {
    fn nested() -> Self {
        Self::Nested(MutationTree::default())
    }

    fn writes_value(&self) -> bool {
        match self {
            Self::Set(_) => true,
            Self::Remove => false,
            Self::Nested(children) => children.mutations().any(Self::writes_value),
        }
    }
}

fn require_removals<'a>(mut mutations: impl Iterator<Item = &'a Mutation<'a>>) -> Result<()> {
    if mutations.any(Mutation::writes_value) {
        return Err(Error::InvalidArgument(
            "document path provided in update expression is invalid for update".into(),
        ));
    }
    Ok(())
}

struct UpdatedPaths {
    enabled: bool,
    current: Vec<PathSegment>,
    resolved: Vec<AttrPath>,
}

impl UpdatedPaths {
    fn new(return_values: ReturnValues) -> Self {
        Self {
            enabled: return_values == ReturnValues::UpdatedNew,
            current: Vec::new(),
            resolved: Vec::new(),
        }
    }

    fn at(
        &mut self,
        segment: impl FnOnce() -> PathSegment,
        apply: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        if !self.enabled {
            return apply(self);
        }
        self.current.push(segment());
        let result = apply(self);
        self.current.pop();
        result
    }

    fn record(&mut self, segment: impl FnOnce() -> PathSegment) {
        if self.enabled {
            let mut path = Vec::with_capacity(self.current.len() + 1);
            path.extend_from_slice(&self.current);
            path.push(segment());
            self.resolved.push(AttrPath(path));
        }
    }
}
