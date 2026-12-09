use super::node::KeyData;
use super::{
    MAX_DEPTH,
    codec::{self},
    node::{Child, Entry, Key, Node},
};
use crate::Error;
use crate::{
    Address, Result,
    page::{PageRead, VerifiedPage},
};
use std::cmp::Ordering;

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Bounds {
    pub minimum: Option<Key>,
    pub upper: Option<Key>,
}
impl Bounds {
    pub fn child(&self, children: &[Child], index: usize) -> Self {
        Self {
            minimum: Some(children[index].min.clone()),
            upper: self.child_upper(children, index).cloned(),
        }
    }
    pub(super) fn child_upper<'a>(
        &'a self,
        children: &'a [Child],
        index: usize,
    ) -> Option<&'a Key> {
        children
            .get(index + 1)
            .map(|c| &c.min)
            .or(self.upper.as_ref())
    }
    fn validate<R: PageRead + ?Sized>(&self, reader: &R, node: &Node) -> Result<()> {
        let Some((min, max)) = node.min_max() else {
            return Err(Error::corruption("empty tree node"));
        };
        self.validate_keys(reader, min, max)
    }
    pub(super) fn validate_keys<R: PageRead + ?Sized, T: AsRef<[u8]>>(
        &self,
        reader: &R,
        first: &KeyData<T>,
        last: &KeyData<T>,
    ) -> Result<()> {
        if let Some(minimum) = &self.minimum
            && first.compare_key(reader, minimum)? != Ordering::Equal
        {
            return Err(Error::corruption(
                "child minimum does not match parent boundary",
            ));
        }
        if let Some(upper) = &self.upper
            && last.compare_key(reader, upper)? != Ordering::Less
        {
            return Err(Error::corruption("node exceeds upper parent boundary"));
        }
        Ok(())
    }
}
pub(super) struct Frame {
    pub address: Address,
    pub page: Box<VerifiedPage>,
    pub bounds: Bounds,
    pub level: u8,
    pub index: usize,
}
impl Frame {
    pub fn decode<R: PageRead + ?Sized>(&self, reader: &R) -> Result<Node> {
        let node = Node::decode(reader, &self.page)?;
        if node.level() != self.level {
            return Err(Error::corruption("tree node level changed"));
        }
        self.bounds.validate(reader, &node)?;
        Ok(node)
    }
}
#[derive(Clone, Copy)]
pub(super) enum Seek<'a> {
    First,
    Last,
    Key(&'a [u8]),
}
pub(super) fn load<R: PageRead + ?Sized>(
    reader: &R,
    address: Address,
    bounds: Bounds,
    expected: Option<u8>,
    ancestors: impl IntoIterator<Item = Address>,
    depth: usize,
) -> Result<(Frame, Node)> {
    codec::address(address)?;
    if depth >= MAX_DEPTH || ancestors.into_iter().any(|a| a == address) {
        return Err(Error::corruption("tree depth limit or child-pointer cycle"));
    }
    let page = Box::new(reader.read_verified_page(address)?);
    let node = Node::decode(reader, &page)?;
    if expected.is_some_and(|level| level != node.level()) {
        return Err(Error::corruption("child level does not follow parent"));
    }
    bounds.validate(reader, &node)?;
    Ok((
        Frame {
            address,
            page,
            bounds,
            level: node.level(),
            index: 0,
        },
        node,
    ))
}
pub(super) fn seek<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: Seek<'_>,
) -> Result<(Vec<Frame>, Frame, Vec<Entry>)> {
    let mut frames = Vec::with_capacity(MAX_DEPTH);
    let mut address = root;
    let mut bounds = Bounds::default();
    let mut expected = None;
    loop {
        let (mut frame, node) = load(
            reader,
            address,
            bounds,
            expected,
            frames.iter().map(|f: &Frame| f.address),
            frames.len(),
        )?;
        match node {
            Node::Leaf(entries) => return Ok((frames, frame, entries)),
            Node::Branch {
                level,
                ref children,
            } => {
                let index = match target {
                    Seek::First => 0,
                    Seek::Last => children.len() - 1,
                    Seek::Key(key) => node.select(reader, key)?,
                };
                address = children[index].address;
                bounds = frame.bounds.child(children, index);
                expected = Some(level - 1);
                frame.index = index;
                frames.push(frame);
            }
        }
    }
}
pub(super) struct PrefixPosition {
    pub index: usize,
    pub proven_in_prefix_end: usize,
    pub known_past_prefix: Option<usize>,
}

pub(super) fn position<R: PageRead + ?Sized>(
    reader: &R,
    entries: &[Entry],
    key: &[u8],
    upper: bool,
) -> Result<usize> {
    let (mut low, mut high) = (0, entries.len());
    while low < high {
        let middle = low + (high - low) / 2;
        let order = entries[middle].key.compare(reader, key)?;
        if order == Ordering::Less || (upper && order == Ordering::Equal) {
            low = middle + 1
        } else {
            high = middle
        }
    }
    Ok(low)
}

pub(super) fn position_with_prefix<R: PageRead + ?Sized>(
    reader: &R,
    entries: &[Entry],
    key: &[u8],
    upper: bool,
) -> Result<PrefixPosition> {
    let (mut low, mut high) = (0, entries.len());
    let mut proven_in_prefix_end = 0;
    let mut known_past_prefix: Option<usize> = None;
    while low < high {
        let middle = low + (high - low) / 2;
        let (order, in_prefix) = entries[middle].key.compare_prefix(reader, key)?;
        if order == Ordering::Greater {
            if in_prefix {
                proven_in_prefix_end = proven_in_prefix_end.max(middle + 1);
            } else {
                known_past_prefix = Some(known_past_prefix.map_or(middle, |cur| cur.min(middle)));
            }
        }
        if order == Ordering::Less || (upper && order == Ordering::Equal) {
            low = middle + 1
        } else {
            high = middle
        }
    }
    Ok(PrefixPosition {
        index: low,
        proven_in_prefix_end,
        known_past_prefix,
    })
}
