use super::{
    MAX_DEPTH, MAX_VALUE_BYTES, Tree,
    codec::{self},
    node::{Child, Entry, Key, Node, Value},
    path::{self, Bounds, Frame, Seek},
    validate_key,
};
use crate::{Error, Result, page::PageWrite};
use std::cmp::Ordering;

impl Tree {
    pub fn insert<W: PageWrite + ?Sized>(
        &self,
        writer: &mut W,
        key: &[u8],
        value: &[u8],
    ) -> Result<Self> {
        validate_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "tree value exceeds 65536 bytes".into(),
            ));
        }
        let (mut frames, mut entries) = match self.root {
            Some(root) => {
                let (frames, _, entries) = path::seek(writer, root, Seek::Key(key))?;
                (frames, entries)
            }
            None => (Vec::new(), Vec::new()),
        };
        let index = path::position(writer, &entries, key, false)?;
        if let Some(entry) = entries.get(index)
            && entry.key.compare(writer, key)? == Ordering::Equal
        {
            if entry.value.equals(writer, value)? {
                return Ok(*self);
            }
            entries[index].value = Value::create(writer, value)?;
        } else {
            let key = Key::create(writer, key)?;
            let value = Value::create(writer, value)?;
            entries.insert(index, Entry { key, value });
        }
        let mut replacement = emit(writer, Node::Leaf(entries))?;
        while let Some(frame) = frames.pop() {
            let Node::Branch {
                level,
                mut children,
            } = frame.decode(writer)?
            else {
                return Err(Error::corruption("mutation ancestor is not a branch"));
            };
            if frame.index >= children.len() {
                return Err(Error::corruption("mutation child index out of bounds"));
            }
            children.splice(frame.index..=frame.index, replacement);
            replacement = emit(writer, Node::Branch { level, children })?;
        }
        let root = if replacement.len() == 1 {
            replacement[0].address
        } else {
            let level = replacement[0]
                .level
                .checked_add(1)
                .filter(|n| usize::from(*n) < MAX_DEPTH)
                .ok_or_else(|| Error::ResourceExhausted("tree depth limit reached".into()))?;
            Node::Branch {
                level,
                children: replacement,
            }
            .write(writer)?
            .address
        };
        Ok(Self::new(Some(root)))
    }
    pub fn delete<W: PageWrite + ?Sized>(&self, writer: &mut W, key: &[u8]) -> Result<Self> {
        validate_key(key)?;
        let Some(root) = self.root else {
            return Ok(*self);
        };
        let (mut frames, _, mut entries) = path::seek(writer, root, Seek::Key(key))?;
        let index = path::position(writer, &entries, key, false)?;
        if entries.get(index).is_none()
            || entries[index].key.compare(writer, key)? != Ordering::Equal
        {
            return Ok(*self);
        }
        entries.remove(index);
        let mut replacement = if entries.is_empty() {
            None
        } else {
            Some(Node::Leaf(entries).write(writer)?)
        };
        while let Some(frame) = frames.pop() {
            let Node::Branch {
                level,
                mut children,
            } = frame.decode(writer)?
            else {
                return Err(Error::corruption("deletion ancestor is not a branch"));
            };
            if frame.index >= children.len() {
                return Err(Error::corruption("deletion child index out of bounds"));
            }
            match replacement {
                Some(child) => children[frame.index] = child,
                None => {
                    children.remove(frame.index);
                }
            }
            replacement = if children.is_empty() {
                None
            } else {
                Some(Node::Branch { level, children }.write(writer)?)
            };
        }
        let Some(child) = replacement else {
            return Ok(Self::empty());
        };
        collapse(writer, child)
    }
}

pub(super) fn collapse<W: PageWrite + ?Sized>(writer: &W, mut child: Child) -> Result<Tree> {
    let mut ancestors = Vec::<Frame>::with_capacity(MAX_DEPTH);
    let mut bounds = Bounds::default();
    loop {
        let (frame, node) = path::load(
            writer,
            child.address,
            bounds,
            Some(child.level),
            ancestors.iter().map(|f| f.address),
            ancestors.len(),
        )?;
        match node {
            Node::Branch { children, .. } if children.len() == 1 => {
                bounds = frame.bounds.child(&children, 0);
                child = children[0].clone();
                ancestors.push(frame);
            }
            _ => return Ok(Tree::new(Some(child.address))),
        }
    }
}
fn emit<W: PageWrite + ?Sized>(writer: &mut W, node: Node) -> Result<Vec<Child>> {
    if node.size() <= codec::BODY_BYTES {
        return Ok(vec![node.write(writer)?]);
    }
    match node {
        Node::Leaf(mut entries) => {
            let split = leaf_split(entries.iter().map(Entry::size))?;
            let right = entries.split_off(split);
            Ok(vec![
                Node::Leaf(entries).write(writer)?,
                Node::Leaf(right).write(writer)?,
            ])
        }
        Node::Branch {
            level,
            mut children,
        } => {
            let split = split(children.iter().map(Child::size))?;
            let right = children.split_off(split);
            Ok(vec![
                Node::Branch { level, children }.write(writer)?,
                Node::Branch {
                    level,
                    children: right,
                }
                .write(writer)?,
            ])
        }
    }
}
fn split(sizes: impl Iterator<Item = usize> + Clone) -> Result<usize> {
    balanced_split(sizes)
        .ok_or_else(|| Error::corruption("tree node cannot split within page bounds"))
}
fn leaf_split(sizes: impl Iterator<Item = usize> + Clone) -> Result<usize> {
    balanced_leaf_split(sizes)
        .ok_or_else(|| Error::corruption("tree leaf cannot split within page bounds"))
}
fn balanced_split(sizes: impl Iterator<Item = usize> + Clone) -> Option<usize> {
    let total: usize = sizes.clone().sum();
    let count = sizes.clone().count();
    let mut left = 0usize;
    let mut best = None;
    for (index, size) in sizes.enumerate() {
        left += size;
        if index + 1 == count {
            break;
        }
        let right = total - left;
        if left <= codec::BODY_BYTES && right <= codec::BODY_BYTES {
            let distance = left.abs_diff(right);
            if best.is_none_or(|(_, best_distance)| distance < best_distance) {
                best = Some((index + 1, distance));
            }
        }
    }
    best.map(|(index, _)| index)
}
pub(super) fn balanced_leaf_split(sizes: impl Iterator<Item = usize> + Clone) -> Option<usize> {
    let total_kv: usize = sizes.clone().sum();
    let count = sizes.clone().count();
    let mut left_kv = 0usize;
    let mut best = None;
    for (index, size) in sizes.enumerate() {
        left_kv += size;
        let left_count = index + 1;
        if left_count == count {
            break;
        }
        let right_count = count - left_count;
        let right_kv = total_kv - left_kv;
        let left_bytes = codec::leaf_encoded_bytes(left_count, left_kv);
        let right_bytes = codec::leaf_encoded_bytes(right_count, right_kv);
        if left_bytes <= codec::BODY_BYTES && right_bytes <= codec::BODY_BYTES {
            let distance = left_bytes.abs_diff(right_bytes);
            if best.is_none_or(|(_, best_distance)| distance < best_distance) {
                best = Some((left_count, distance));
            }
        }
    }
    best.map(|(index, _)| index)
}
