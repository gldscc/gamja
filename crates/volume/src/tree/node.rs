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
pub(super) use codec::{BRANCH_MAX_CHILDREN, LEAF_MAX_ENTRIES, leaf_encoded_bytes, leaf_tags_len};
pub(super) use key::{Key, KeyData, KeyRef};
pub(super) use value::{Value, ValueRef};
pub(super) const INLINE: usize = 256;
pub(super) fn header(page: &crate::page::VerifiedPage) -> Result<Header> {
    let header = page.header();
    if header.level as usize >= MAX_DEPTH || header.count == 0 {
        return Err(corrupt("empty node or excessive tree level"));
    }
    match header.kind {
        codec::LEAF if header.level == 0 && header.count <= LEAF_MAX_ENTRIES => {}
        codec::BRANCH if header.level > 0 && header.count <= BRANCH_MAX_CHILDREN => {}
        _ => return Err(corrupt("invalid tree node kind/level/count")),
    }
    Ok(header)
}

/// Validate the canonical `GAMJAT02` leaf structure (tag padding, offset directory, per-entry
/// tags, key/value syntax, exact length). Returns `Ok(true)` iff every key is `Key::Inline`
/// and strictly sorted — enabling O(1) bounds check + SIMD tag scan on cached point reads.
pub(crate) fn verify_leaf_structure(
    page: &[u8; crate::PAGE_BYTES],
    header: Header,
) -> Result<bool> {
    if header.kind != codec::LEAF
        || header.level != 0
        || header.count == 0
        || header.count > LEAF_MAX_ENTRIES
    {
        return Err(corrupt("invalid leaf header"));
    }
    let count = header.count;
    let tags_len = leaf_tags_len(count);
    let kv_start = tags_len + 2 * count;
    if header.used < kv_start {
        return Err(corrupt("leaf body shorter than tag/offset directory"));
    }
    let body = &page[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
    let tags = &body[..tags_len];
    if tags[count..].iter().any(|&b| b != 0) {
        return Err(corrupt("nonzero leaf tag padding"));
    }
    let offsets_bytes = &body[tags_len..kv_start];
    let mut decoder = Decoder::new(&body[kv_start..]);
    let mut all_inline = true;
    let mut prev_inline: Option<&[u8]> = None;
    for index in 0..count {
        let expected_offset =
            u16::from_le_bytes([offsets_bytes[2 * index], offsets_bytes[2 * index + 1]]) as usize;
        if decoder.position() != expected_offset {
            return Err(corrupt("leaf offset directory mismatch"));
        }
        let key = KeyRef::decode(&mut decoder)?;
        if tags[index] != key.tag() {
            return Err(corrupt("leaf key tag mismatch"));
        }
        match key {
            KeyRef::Inline(bytes) => {
                if let Some(prev) = prev_inline
                    && prev >= bytes
                {
                    return Err(corrupt("leaf keys are not strictly ordered"));
                }
                prev_inline = Some(bytes);
            }
            KeyRef::External { .. } => {
                all_inline = false;
                prev_inline = None;
            }
        }
        ValueRef::decode(&mut decoder)?;
    }
    decoder.finish()?;
    Ok(all_inline)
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
            Self::Leaf(entries) => {
                let kv_bytes: usize = entries.iter().map(Entry::size).sum();
                leaf_encoded_bytes(entries.len(), kv_bytes)
            }
            Self::Branch { children, .. } => children.iter().map(Child::size).sum(),
        }
    }
    pub fn write<W: PageWrite + ?Sized>(&self, writer: &mut W) -> Result<Child> {
        let encoded_size = self.size();
        if encoded_size > codec::BODY_BYTES {
            return Err(corrupt("node does not fit page"));
        }
        let mut payload = Vec::with_capacity(encoded_size);
        let (kind, count) = match self {
            Self::Leaf(entries) => {
                if entries.is_empty() {
                    return Err(corrupt("empty leaf must be represented by an empty root"));
                }
                let count = entries.len();
                let tags_len = leaf_tags_len(count);
                for entry in entries {
                    payload.push(entry.key.tag());
                }
                payload.resize(tags_len, 0);
                let mut kv_offset = 0usize;
                for entry in entries {
                    let offset = u16::try_from(kv_offset)
                        .map_err(|_| corrupt("leaf entry offset exceeds u16"))?;
                    payload.extend_from_slice(&offset.to_le_bytes());
                    kv_offset += entry.size();
                }
                for entry in entries {
                    entry.key.encode(&mut payload);
                    entry.value.encode(&mut payload);
                }
                (codec::LEAF, count)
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
        let body = &page.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        let node = match header.kind {
            codec::LEAF => {
                let count = header.count;
                let tags_len = leaf_tags_len(count);
                let kv_start = tags_len + 2 * count;
                if body.len() < kv_start {
                    return Err(corrupt("leaf body shorter than tag/offset directory"));
                }
                let tags = &body[..tags_len];
                if tags[count..].iter().any(|&b| b != 0) {
                    return Err(corrupt("nonzero leaf tag padding"));
                }
                let offsets_bytes = &body[tags_len..kv_start];
                let mut d = Decoder::new(&body[kv_start..]);
                let mut entries = Vec::with_capacity(count);
                for index in 0..count {
                    let expected_offset = u16::from_le_bytes([
                        offsets_bytes[2 * index],
                        offsets_bytes[2 * index + 1],
                    ]) as usize;
                    if d.position() != expected_offset {
                        return Err(corrupt("leaf offset directory mismatch"));
                    }
                    let key = Key::decode(&mut d)?;
                    if tags[index] != key.tag() {
                        return Err(corrupt("leaf key tag mismatch"));
                    }
                    let value = Value::decode(&mut d)?;
                    entries.push(Entry { key, value });
                }
                d.finish()?;
                Self::Leaf(entries)
            }
            codec::BRANCH => {
                let mut d = Decoder::new(body);
                let mut children = Vec::with_capacity(header.count);
                for _ in 0..header.count {
                    children.push(Child {
                        min: Key::decode(&mut d)?,
                        address: d.address()?,
                        level: header.level - 1,
                    })
                }
                d.finish()?;
                Self::Branch {
                    level: header.level,
                    children,
                }
            }
            _ => return Err(corrupt("invalid tree node kind/level/count")),
        };
        match &node {
            Self::Leaf(entries) => {
                if !page.inline_leaf_verified() {
                    for pair in entries.windows(2) {
                        if pair[0].key.compare_key(reader, &pair[1].key)?
                            != std::cmp::Ordering::Less
                        {
                            return Err(corrupt("leaf keys are not strictly ordered"));
                        }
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
