use super::{
    MAX_DEPTH,
    codec::{self, Decoder, Header, corrupt},
};
use crate::{
    Address, Error, Result,
    page::{PageRead, PageWrite},
};
mod key;
mod value;
pub(super) use key::{Key, KeyData, KeyRef};
pub(super) use value::{Value, ValueRef};
pub(super) const INLINE: usize = 256;
pub(super) fn header(page: &crate::page::VerifiedPage) -> Result<Header> {
    let header = page.header();
    if header.level as usize >= MAX_DEPTH || header.count == 0 {
        return Err(corrupt("empty node or excessive tree level"));
    }
    match header.kind {
        codec::LEAF if header.level == 0 && header.count <= codec::BODY_BYTES / 8 => {}
        codec::BRANCH
            if header.level > 0
                && header.count <= codec::BODY_BYTES / (3 + Address::ENCODED_BYTES) => {}
        _ => return Err(corrupt("invalid tree node kind/level/count")),
    }
    Ok(header)
}
#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub key: Key,
    pub value: Value,
}
impl Entry {
    pub fn size(&self) -> usize {
        self.key.size() + self.value.size()
    }
}
#[derive(Clone, Debug)]
pub(super) struct Child {
    pub min: Key,
    pub address: Address,
    pub level: u8,
}
impl Child {
    pub fn size(&self) -> usize {
        self.min.size() + Address::ENCODED_BYTES
    }
}
#[derive(Debug)]
pub(super) enum Node {
    Leaf(Vec<Entry>),
    Branch { level: u8, children: Vec<Child> },
}
impl Node {
    pub fn level(&self) -> u8 {
        match self {
            Self::Leaf(_) => 0,
            Self::Branch { level, .. } => *level,
        }
    }
    pub fn min(&self) -> &Key {
        match self {
            Self::Leaf(entries) => &entries[0].key,
            Self::Branch { children, .. } => &children[0].min,
        }
    }
    pub fn max(&self) -> &Key {
        match self {
            Self::Leaf(entries) => &entries.last().unwrap().key,
            Self::Branch { children, .. } => &children.last().unwrap().min,
        }
    }
    pub fn size(&self) -> usize {
        match self {
            Self::Leaf(entries) => entries.iter().map(Entry::size).sum(),
            Self::Branch { children, .. } => children.iter().map(Child::size).sum(),
        }
    }
    pub fn write<W: PageWrite + ?Sized>(&self, writer: &mut W) -> Result<Child> {
        if self.size() > codec::BODY_BYTES {
            return Err(corrupt("node does not fit page"));
        }
        let mut payload = Vec::with_capacity(self.size());
        let (kind, count) = match self {
            Self::Leaf(entries) => {
                if entries.is_empty() {
                    return Err(corrupt("empty leaf must be represented by an empty root"));
                }
                for entry in entries {
                    entry.key.encode(&mut payload);
                    entry.value.encode(&mut payload)
                }
                (codec::LEAF, entries.len())
            }
            Self::Branch { level, children } => {
                if *level == 0 || *level as usize >= MAX_DEPTH || children.is_empty() {
                    return Err(corrupt("invalid branch level or child count"));
                }
                for child in children {
                    if child.level + 1 != *level {
                        return Err(corrupt("mixed child levels"));
                    }
                    codec::address(child.address)?;
                    child.min.encode(&mut payload);
                    payload.extend_from_slice(&child.address.encode())
                }
                (codec::BRANCH, children.len())
            }
        };
        let page = codec::encode(
            Header {
                kind,
                level: self.level(),
                count,
                used: payload.len(),
            },
            &payload,
        )?;
        let address = writer.append_page(&page)?;
        codec::address(address)?;
        Ok(Child {
            min: self.min().clone(),
            address,
            level: self.level(),
        })
    }
    pub fn decode<R: PageRead + ?Sized>(
        reader: &R,
        page: &crate::page::VerifiedPage,
    ) -> Result<Self> {
        let header = header(page)?;
        let mut d =
            Decoder::new(&page.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used]);
        let node = match header.kind {
            codec::LEAF if header.level == 0 && header.count <= codec::BODY_BYTES / 8 => {
                let mut entries = Vec::with_capacity(header.count);
                for _ in 0..header.count {
                    entries.push(Entry {
                        key: Key::decode(&mut d)?,
                        value: Value::decode(&mut d)?,
                    })
                }
                Self::Leaf(entries)
            }
            codec::BRANCH
                if header.level > 0
                    && header.count <= codec::BODY_BYTES / (3 + Address::ENCODED_BYTES) =>
            {
                let mut children = Vec::with_capacity(header.count);
                for _ in 0..header.count {
                    children.push(Child {
                        min: Key::decode(&mut d)?,
                        address: d.address()?,
                        level: header.level - 1,
                    })
                }
                Self::Branch {
                    level: header.level,
                    children,
                }
            }
            _ => return Err(corrupt("invalid tree node kind/level/count")),
        };
        d.finish()?;
        match &node {
            Self::Leaf(entries) => {
                for pair in entries.windows(2) {
                    if pair[0].key.compare_key(reader, &pair[1].key)? != std::cmp::Ordering::Less {
                        return Err(corrupt("leaf keys are not strictly ordered"));
                    }
                }
            }
            Self::Branch { children, .. } => {
                for pair in children.windows(2) {
                    if pair[0].min.compare_key(reader, &pair[1].min)? != std::cmp::Ordering::Less {
                        return Err(corrupt("branch minimum keys are not strictly ordered"));
                    }
                }
            }
        }
        Ok(node)
    }
    pub fn select<R: PageRead + ?Sized>(&self, reader: &R, key: &[u8]) -> Result<usize> {
        let Self::Branch { children, .. } = self else {
            return Err(Error::Corruption(
                "expected branch while selecting child".into(),
            ));
        };
        let (mut low, mut high) = (0, children.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if children[middle].min.compare(reader, key)? != std::cmp::Ordering::Greater {
                low = middle + 1
            } else {
                high = middle
            }
        }
        Ok(low.saturating_sub(1))
    }
}
