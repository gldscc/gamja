use super::{
    MAX_SCAN, ScanPage, Tree,
    codec::corrupt,
    node::{Entry, Node},
    path::{self, Bounds, Frame, Seek},
    validate_key,
};
use crate::{Address, Result, page::PageRead};

pub struct Cursor {
    root: Option<Address>,
    after: Option<Vec<u8>>,
    reverse: bool,
    frames: Vec<Frame>,
    leaf: Option<Vec<Entry>>,
    position: usize,
    initialized: bool,
    finished: bool,
}
impl Cursor {
    pub(super) fn new(root: Option<Address>, after: Option<&[u8]>, reverse: bool) -> Result<Self> {
        if let Some(key) = after {
            validate_key(key)?;
        }
        Ok(Self {
            root,
            after: after.map(<[u8]>::to_vec),
            reverse,
            frames: Vec::new(),
            leaf: None,
            position: 0,
            initialized: false,
            finished: false,
        })
    }
    pub fn next<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.next_where(reader, |_| true)
    }
    pub(crate) fn next_where<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        mut include: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let result = (|| {
            while let Some(entry) = self.next_entry(reader)? {
                let key = entry.key.read(reader)?;
                if include(&key) {
                    return Ok(Some((key, entry.value.read(reader)?)));
                }
            }
            Ok(None)
        })();
        if result.is_err() {
            self.finished = true;
        }
        result
    }
    fn initialize<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<()> {
        self.initialized = true;
        let Some(root) = self.root else {
            self.finished = true;
            return Ok(());
        };
        let target = match self.after.as_deref() {
            Some(key) => Seek::Key(key),
            None if self.reverse => Seek::Last,
            None => Seek::First,
        };
        let (mut frames, leaf, entries) = path::seek(reader, root, target)?;
        self.position = match self.after.as_deref() {
            Some(key) => path::position(reader, &entries, key, !self.reverse)?,
            None if self.reverse => entries.len(),
            None => 0,
        };
        frames.push(leaf);
        self.frames = frames;
        self.leaf = Some(entries);
        Ok(())
    }
    pub(super) fn next_entry<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<Option<Entry>> {
        if self.finished {
            return Ok(None);
        }
        if !self.initialized {
            self.initialize(reader)?;
        }
        loop {
            if let Some(entries) = &self.leaf {
                if self.reverse {
                    if self.position > 0 {
                        self.position -= 1;
                        return Ok(Some(entries[self.position].clone()));
                    }
                } else if self.position < entries.len() {
                    let entry = entries[self.position].clone();
                    self.position += 1;
                    return Ok(Some(entry));
                }
            }
            self.leaf = None;
            if !self.advance(reader)? {
                self.finished = true;
                return Ok(None);
            }
        }
    }
    fn advance<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<bool> {
        if self.frames.last().is_some_and(|f| f.level == 0) {
            self.frames.pop();
        }
        while let Some(frame) = self.frames.last() {
            let node = frame.decode(reader)?;
            let Node::Branch { level, children } = node else {
                return Err(corrupt("cursor ancestor is not a branch"));
            };
            let next = if self.reverse {
                frame.index.checked_sub(1)
            } else {
                frame
                    .index
                    .checked_add(1)
                    .filter(|index| *index < children.len())
            };
            let Some(index) = next else {
                self.frames.pop();
                continue;
            };
            let address = children[index].address;
            let bounds = frame.bounds.child(&children, index);
            self.frames.last_mut().unwrap().index = index;
            self.descend(reader, address, bounds, level - 1)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn descend<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        mut address: Address,
        mut bounds: Bounds,
        mut level: u8,
    ) -> Result<()> {
        loop {
            let (mut frame, node) = path::load(
                reader,
                address,
                bounds,
                Some(level),
                self.frames.iter().map(|f| f.address),
                self.frames.len(),
            )?;
            match node {
                Node::Leaf(entries) => {
                    self.position = if self.reverse { entries.len() } else { 0 };
                    self.leaf = Some(entries);
                    self.frames.push(frame);
                    return Ok(());
                }
                Node::Branch {
                    level: current,
                    children,
                } => {
                    let index = if self.reverse { children.len() - 1 } else { 0 };
                    address = children[index].address;
                    bounds = frame.bounds.child(&children, index);
                    level = current - 1;
                    frame.index = index;
                    self.frames.push(frame);
                }
            }
        }
    }
}

impl Tree {
    pub fn get<R: PageRead + ?Sized>(&self, reader: &R, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get_reserved(reader, key, |_| Ok(()))
    }
    pub(crate) fn get_reserved<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        key: &[u8],
        reserve_value: impl FnOnce(usize) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        let Some(root) = self.root else {
            return Ok(None);
        };
        super::point::get(reader, root, key, reserve_value)
    }
    pub fn cursor(&self, after: Option<&[u8]>) -> Result<Cursor> {
        Cursor::new(self.root, after, false)
    }
    pub fn cursor_reverse(&self, before: Option<&[u8]>) -> Result<Cursor> {
        Cursor::new(self.root, before, true)
    }
    pub fn scan<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage> {
        self.scan_direction(reader, after, limit, false)
    }
    /// Descending order, with an exclusive `before` key; None starts at the maximum key.
    pub fn scan_reverse<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        before: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage> {
        self.scan_direction(reader, before, limit, true)
    }
    fn scan_direction<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        after: Option<&[u8]>,
        limit: usize,
        reverse: bool,
    ) -> Result<ScanPage> {
        if limit == 0 || limit > MAX_SCAN {
            return Err(crate::Error::InvalidArgument(
                "tree scan limit must contain 1..=128 entries",
            ));
        }
        let mut cursor = Cursor::new(self.root, after, reverse)?;
        let mut entries = Vec::with_capacity(limit);
        while entries.len() < limit {
            match cursor.next(reader)? {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        let next_cursor = if entries.len() == limit && cursor.next_entry(reader)?.is_some() {
            entries.last().map(|e| e.0.clone())
        } else {
            None
        };
        Ok(ScanPage {
            entries,
            next_cursor,
        })
    }
    pub fn visit_pages<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        mut visitor: impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        let Some(root) = self.root else { return Ok(()) };
        let (frame, _) = path::load(reader, root, Bounds::default(), None, std::iter::empty(), 0)?;
        let mut frames = vec![(frame, false)];
        while !frames.is_empty() {
            let index = frames.len() - 1;
            let node = frames[index].0.decode(reader)?;
            if !frames[index].1 {
                visitor(frames[index].0.address)?;
                match &node {
                    Node::Leaf(entries) => {
                        for entry in entries {
                            entry.key.visit(reader, &mut visitor)?;
                            entry.value.visit(reader, &mut visitor)?;
                        }
                    }
                    Node::Branch { children, .. } => {
                        for child in children {
                            child.min.visit(reader, &mut visitor)?;
                        }
                    }
                }
                frames[index].1 = true;
            }
            match node {
                Node::Leaf(_) => {
                    frames.pop();
                }
                Node::Branch { level, children } => {
                    let child_index = frames[index].0.index;
                    if child_index >= children.len() {
                        frames.pop();
                        continue;
                    }
                    let child = children[child_index].clone();
                    let bounds = frames[index].0.bounds.child(&children, child_index);
                    frames[index].0.index += 1;
                    let (frame, _) = path::load(
                        reader,
                        child.address,
                        bounds,
                        Some(level - 1),
                        frames.iter().map(|f| f.0.address),
                        frames.len(),
                    )?;
                    frames.push((frame, false));
                }
            }
        }
        Ok(())
    }
}
