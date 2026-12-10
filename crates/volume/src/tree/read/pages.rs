//! Resumable preorder traversal of one immutable tree root.

use super::super::{
    Tree,
    node::{Key, Node, Value},
    path::{self, Bounds},
};
use crate::{Address, Result, page::PageRead};
use std::{collections::VecDeque, num::NonZeroUsize};

/// In-memory continuation for one root. Resume with a pinned reader of that
/// same root in the same Store. The cursor does not hold a snapshot pin.
pub struct PageCursor {
    root: Option<Address>,
    frames: Vec<VisitFrame>,
    next: Option<Work>,
    chain: VecDeque<Address>,
}

struct VisitFrame {
    address: Address,
    bounds: Bounds,
    node: Node,
    slot: usize,
}

enum Work {
    Node {
        address: Address,
        bounds: Bounds,
        level: Option<u8>,
    },
    External(External),
}

enum External {
    Key(Key),
    Value(Value),
}

/// A validated physical page address or a leaf value header. Overflow values
/// are represented by an absent inline slice.
pub enum PageVisit<'a> {
    Page(Address),
    ValueHeader {
        key: &'a [u8],
        inline: Option<&'a [u8]>,
    },
}

impl Tree {
    pub fn page_cursor(&self) -> PageCursor {
        PageCursor {
            root: self.root,
            frames: Vec::new(),
            next: self.root.map(|address| Work::Node {
                address,
                bounds: Bounds::default(),
                level: None,
            }),
            chain: VecDeque::new(),
        }
    }

    pub fn visit_pages<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        mut visitor: impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.page_cursor();
        while !cursor.visit_batch(reader, NonZeroUsize::MAX, false, |item| match item {
            PageVisit::Page(address) => visitor(address),
            PageVisit::ValueHeader { .. } => Ok(()),
        })? {}
        Ok(())
    }
}

impl PageCursor {
    pub fn root(&self) -> Option<Address> {
        self.root
    }

    /// Report at most `limit` page addresses and return whether the pass is complete.
    /// Each unit visits at most one node (including its bounded key validation
    /// and optional leaf headers) or one overflow chain. A chain can span ticks,
    /// retaining at most one verified value's worth of addresses. Node state is
    /// bounded by tree depth. Discard this cursor on error.
    pub fn visit_batch<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        limit: NonZeroUsize,
        include_headers: bool,
        mut visit: impl FnMut(PageVisit<'_>) -> Result<()>,
    ) -> Result<bool> {
        let mut remaining = limit.get();
        while remaining > 0 {
            if let Some(address) = self.chain.pop_front() {
                visit(PageVisit::Page(address))?;
                remaining -= 1;
                continue;
            }
            let Some(work) = self.next.take().or_else(|| self.advance()) else {
                return Ok(true);
            };
            match work {
                Work::Node {
                    address,
                    bounds,
                    level,
                } => {
                    let (frame, node) = path::load(
                        reader,
                        address,
                        bounds,
                        level,
                        self.frames.iter().map(|frame| frame.address),
                        self.frames.len(),
                    )?;
                    if include_headers {
                        visit_headers(reader, &node, &mut visit)?;
                    }
                    self.frames.push(VisitFrame {
                        address,
                        bounds: frame.bounds,
                        node,
                        slot: 0,
                    });
                    visit(PageVisit::Page(address))?;
                    remaining -= 1;
                }
                Work::External(external) => {
                    let mut emit = |address| {
                        if remaining == 0 {
                            self.chain.push_back(address);
                        } else {
                            visit(PageVisit::Page(address))?;
                            remaining -= 1;
                        }
                        Ok(())
                    };
                    match external {
                        External::Key(key) => key.visit(reader, &mut emit)?,
                        External::Value(value) => value.visit(reader, &mut emit)?,
                    }
                }
            }
        }
        // Resolve completion at the exact budget boundary without reading ahead.
        if self.next.is_none() {
            self.next = self.advance();
        }
        Ok(self.chain.is_empty() && self.next.is_none())
    }

    fn advance(&mut self) -> Option<Work> {
        while let Some(frame) = self.frames.last_mut() {
            if let Some(work) = frame.next_work() {
                return Some(work);
            }
            self.frames.pop();
        }
        None
    }
}

fn visit_headers<R: PageRead + ?Sized>(
    reader: &R,
    node: &Node,
    visit: &mut impl FnMut(PageVisit<'_>) -> Result<()>,
) -> Result<()> {
    if let Node::Leaf(entries) = node {
        for entry in entries {
            let external;
            let key = match &entry.key {
                Key::Inline(bytes) => bytes.as_slice(),
                key => {
                    external = key.read(reader)?;
                    &external
                }
            };
            let inline = match &entry.value {
                Value::Inline(bytes) => Some(bytes.as_slice()),
                _ => None,
            };
            visit(PageVisit::ValueHeader { key, inline })?;
        }
    }
    Ok(())
}

impl VisitFrame {
    fn next_work(&mut self) -> Option<Work> {
        loop {
            let slot = self.slot;
            self.slot += 1;
            match &self.node {
                Node::Leaf(entries) => {
                    let entry = entries.get(slot / 2)?;
                    if slot.is_multiple_of(2) {
                        if matches!(entry.key, Key::External { .. }) {
                            return Some(Work::External(External::Key(entry.key.clone())));
                        }
                    } else if !matches!(entry.value, Value::Inline(_)) {
                        return Some(Work::External(External::Value(entry.value.clone())));
                    }
                }
                Node::Branch { children, level } => {
                    if let Some(child) = children.get(slot) {
                        if matches!(child.min, Key::External { .. }) {
                            return Some(Work::External(External::Key(child.min.clone())));
                        }
                    } else {
                        let index = slot - children.len();
                        let child = children.get(index)?;
                        return Some(Work::Node {
                            address: child.address,
                            bounds: self.bounds.child(children, index),
                            level: Some(*level - 1),
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, PAGE_BYTES, device::Group};
    use std::cell::Cell;

    struct MeasuredReader<'a> {
        disk: &'a Group,
        reads: Cell<usize>,
        damaged: Option<Address>,
    }

    impl PageRead for MeasuredReader<'_> {
        fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
            self.reads.set(self.reads.get() + 1);
            let mut bytes = self.disk.read_page(address)?;
            if self.damaged == Some(address) {
                bytes[0] ^= 1;
            }
            Ok(bytes)
        }
    }

    #[test]
    fn bounded_page_visits_cover_growing_trees_without_restarting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for leaves in [8, 64] {
            let mut disk =
                Group::create_image(dir.path().join(format!("tree-{leaves}")), 32 << 20)?;
            let mut children = Vec::new();
            let mut expected = Vec::new();
            for index in 0..leaves {
                let value = Value::create(&mut disk, &[index; 300])?;
                let Value::External { first, .. } = value else {
                    panic!("expected overflow value");
                };
                let leaf = Node::Leaf(vec![crate::tree::node::Entry {
                    key: Key::create(&mut disk, &[index])?,
                    value,
                }])
                .write(&mut disk)?;
                expected.extend([leaf.address, first]);
                children.push(leaf);
            }
            let root = Node::Branch { level: 1, children }.write(&mut disk)?;
            expected.insert(0, root.address);
            let reader = MeasuredReader {
                disk: &disk,
                reads: Cell::new(0),
                damaged: None,
            };
            for limit in [NonZeroUsize::MIN, NonZeroUsize::new(3).unwrap()] {
                let mut cursor = Tree::new(Some(root.address)).page_cursor();
                let mut visited = Vec::new();
                for batch in expected.chunks(limit.get()) {
                    let previous = visited.len();
                    let done = cursor.visit_batch(&reader, limit, false, |visit| {
                        if let PageVisit::Page(address) = visit {
                            visited.push(address);
                        }
                        Ok(())
                    })?;
                    assert_eq!(&visited[previous..], batch);
                    assert_eq!(reader.reads.replace(0), batch.len());
                    assert_eq!(done, visited.len() == expected.len());
                    assert!(cursor.frames.len() <= 2);
                    assert!(cursor.chain.is_empty());
                }
                assert_eq!(visited, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn budget_defers_corruption_on_the_next_page() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut disk = Group::create_image(dir.path().join("tree"), 32 << 20)?;
        let value = Value::create(&mut disk, &[7; 300])?;
        let Value::External { first, .. } = value else {
            panic!("expected overflow value");
        };
        let leaf = Node::Leaf(vec![crate::tree::node::Entry {
            key: Key::create(&mut disk, b"key")?,
            value,
        }])
        .write(&mut disk)?;
        let reader = MeasuredReader {
            disk: &disk,
            reads: Cell::new(0),
            damaged: Some(first),
        };
        let mut cursor = Tree::new(Some(leaf.address)).page_cursor();
        let mut visited = Vec::new();
        let mut visitor = |visit: PageVisit<'_>| {
            if let PageVisit::Page(address) = visit {
                visited.push(address);
            }
            Ok(())
        };
        assert!(!cursor.visit_batch(&reader, NonZeroUsize::MIN, false, &mut visitor)?);
        assert_eq!(reader.reads.get(), 1);
        assert!(matches!(
            cursor.visit_batch(&reader, NonZeroUsize::MIN, false, visitor),
            Err(Error::Corruption(_))
        ));
        assert_eq!(reader.reads.get(), 2);
        assert_eq!(visited, [leaf.address]);
        Ok(())
    }

    #[test]
    fn largest_overflow_chain_spans_budget_one_ticks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut disk = Group::create_image(dir.path().join("tree"), 32 << 20)?;
        let value = Value::create(&mut disk, &vec![42; crate::tree::MAX_VALUE_BYTES])?;
        let mut expected = Vec::new();
        value.visit(&disk, &mut |address| {
            expected.push(address);
            Ok(())
        })?;
        assert_eq!(expected.len(), crate::tree::overflow::MAX_PAGES);
        let leaf = Node::Leaf(vec![crate::tree::node::Entry {
            key: Key::create(&mut disk, b"key")?,
            value,
        }])
        .write(&mut disk)?;
        let reader = MeasuredReader {
            disk: &disk,
            reads: Cell::new(0),
            damaged: None,
        };
        let tree = Tree::new(Some(leaf.address));
        let mut cursor = tree.page_cursor();
        assert!(
            !cursor.visit_batch(&reader, NonZeroUsize::MIN, true, |visit| {
                match visit {
                    PageVisit::ValueHeader { key, inline } => {
                        assert_eq!((key, inline), (&b"key"[..], None))
                    }
                    PageVisit::Page(address) => assert_eq!(address, leaf.address),
                }
                Ok(())
            })?
        );
        assert_eq!(reader.reads.replace(0), 1);
        for (index, &expected_address) in expected.iter().enumerate() {
            let mut seen = None;
            let done = cursor.visit_batch(&reader, NonZeroUsize::MIN, true, |visit| {
                let PageVisit::Page(address) = visit else {
                    panic!("leaf header was revisited");
                };
                assert!(seen.replace(address).is_none());
                Ok(())
            })?;
            assert_eq!(seen, Some(expected_address));
            let remaining = expected.len() - index - 1;
            assert_eq!(cursor.chain.len(), remaining);
            assert_eq!(done, remaining == 0);
            assert_eq!(
                reader.reads.replace(0),
                if index == 0 { expected.len() } else { 0 }
            );
        }

        let mut empty = Tree::empty().page_cursor();
        assert!(empty.visit_batch(&reader, NonZeroUsize::MIN, true, |_| {
            panic!("empty tree must have no pages");
        })?);
        assert_eq!(reader.reads.get(), 0);
        Ok(())
    }
}
