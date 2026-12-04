//! Sparse document projection preserving map hierarchy and list order.

use super::{
    ast::{AttrPath, PathSegment},
    eval::resolve_path,
};
use contracts::table::{AttributeValue, Item};
use model::{Error, Result};
use std::collections::BTreeMap;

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
            "projected path must begin with an attribute name".into(),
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
            "conflicting path types in projection expression".into(),
        )),
    }
}
