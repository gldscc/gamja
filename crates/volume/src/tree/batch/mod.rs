mod branch;
mod leaf;
mod memory;
mod pack;

use super::{
    MAX_DEPTH, MAX_VALUE_BYTES, Tree, WORKING_BYTES,
    node::{Child, Node},
    path::{self, Bounds},
    validate_key,
};
use crate::{Address, Error, Result, page::PageWrite};

#[derive(Clone, Copy, Debug)]
pub struct Mutation<'a> {
    pub key: &'a [u8],
    pub value: Option<&'a [u8]>,
}
pub(super) struct Forest {
    pub children: Vec<Child>,
    pub changed: bool,
    pub append_tail: bool,
    pub contracted_root: bool,
}

impl Tree {
    /// Requested scratch bound excluding the caller's already bounded/leased mutation bytes.
    pub fn batch_working_bytes(count: usize) -> Result<usize> {
        count
            .checked_mul(1024)
            .and_then(|bytes| bytes.checked_add(WORKING_BYTES))
            .ok_or_else(|| Error::ResourceExhausted("tree batch scratch bound overflow".into()))
    }
    /// Apply a sorted unique bounded batch; each touched leaf/ancestor is reconstructed once.
    /// Callers must bound/lease the input and reserve batch_working_bytes before invoking this method.
    pub fn apply_batch<W: PageWrite + ?Sized>(
        &self,
        writer: &mut W,
        mutations: &[Mutation<'_>],
    ) -> Result<Self> {
        Self::batch_working_bytes(mutations.len())?;
        for mutation in mutations {
            validate_key(mutation.key)?;
            if mutation
                .value
                .is_some_and(|value| value.len() > MAX_VALUE_BYTES)
            {
                return Err(Error::InvalidArgument(
                    "tree batch value exceeds 65536 bytes",
                ));
            }
        }
        if mutations.windows(2).any(|pair| pair[0].key >= pair[1].key) {
            return Err(Error::InvalidArgument(
                "tree batch keys must be strictly increasing",
            ));
        }
        if mutations.is_empty() {
            return Ok(*self);
        }
        let forest = if let Some(root) = self.root {
            apply(
                writer,
                root,
                Bounds::default(),
                None,
                mutations,
                &mut Vec::with_capacity(MAX_DEPTH),
            )?
        } else {
            leaf::apply(writer, None, Vec::new(), mutations)?
        };
        if !forest.changed {
            return Ok(*self);
        }
        let mut roots = forest.children;
        if forest.contracted_root {
            return super::mutate::collapse_child(writer, roots.remove(0));
        }
        loop {
            match roots.len() {
                0 => return Ok(Tree::empty()),
                1 => return super::mutate::collapse(writer, roots.remove(0)),
                _ => {}
            }
            let level = roots[0]
                .level
                .checked_add(1)
                .filter(|n| usize::from(*n) < MAX_DEPTH)
                .ok_or_else(|| Error::ResourceExhausted("batch tree depth limit reached".into()))?;
            let mut emitter = pack::Branches::new(level);
            for child in roots {
                emitter.push(writer, child)?;
            }
            roots = emitter.finish(writer)?;
        }
    }
}

fn apply<W: PageWrite + ?Sized>(
    writer: &mut W,
    address: Address,
    bounds: Bounds,
    expected: Option<u8>,
    mutations: &[Mutation<'_>],
    ancestors: &mut Vec<Address>,
) -> Result<Forest> {
    let (frame, node) = path::load(
        writer,
        address,
        bounds,
        expected,
        ancestors.iter().copied(),
        ancestors.len(),
    )?;
    let original = Child {
        min: node.min().clone(),
        address,
        level: node.level(),
    };
    match node {
        Node::Leaf(entries) => leaf::apply(writer, Some(original), entries, mutations),
        Node::Branch { children, .. } => {
            let bounds = frame.bounds;
            let level = frame.level;
            // Owned node descriptors have already been checked; don't retain duplicate raw bytes
            // while descending. This pays for the bounded deferred branch tail buffer.
            drop(frame.page);
            ancestors.push(address);
            let result = branch::apply(
                writer, &bounds, level, original, children, mutations, ancestors,
            );
            ancestors.pop();
            result
        }
    }
}
pub(super) fn unchanged(original: Option<Child>) -> Forest {
    Forest {
        children: original.into_iter().collect(),
        changed: false,
        append_tail: false,
        contracted_root: false,
    }
}
