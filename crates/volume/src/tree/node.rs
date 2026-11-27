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

/// Compact inline byte storage that keeps small keys/values out of the heap allocator
/// while preserving a `Vec<u8>` fallback up to `INLINE` bytes.
#[derive(Clone, Debug)]
pub(crate) enum InlineBytes<const N: usize> {
    Inline { len: u8, bytes: [u8; N] },
    Heap(Vec<u8>),
}

impl<const N: usize> InlineBytes<N> {
    #[inline]
    pub(crate) fn from_slice(src: &[u8]) -> Self {
        if src.len() <= N {
            let mut bytes = [0u8; N];
            bytes[..src.len()].copy_from_slice(src);
            Self::Inline {
                len: src.len() as u8,
                bytes,
            }
        } else {
            Self::Heap(src.to_vec())
        }
    }

    #[inline]
    pub(crate) fn from_vec(v: Vec<u8>) -> Self {
        if v.len() <= N {
            Self::from_slice(&v)
        } else {
            Self::Heap(v)
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Heap(bytes) => bytes.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, bytes } => bytes[..usize::from(len)].to_vec(),
            Self::Heap(bytes) => bytes,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(bytes) => bytes.len(),
        }
    }
}

impl<const N: usize> PartialEq for InlineBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for InlineBytes<N> {}

impl<const N: usize> AsRef<[u8]> for InlineBytes<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> std::ops::Deref for InlineBytes<N> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<const N: usize> From<&[u8]> for InlineBytes<N> {
    fn from(value: &[u8]) -> Self {
        Self::from_slice(value)
    }
}

impl<const N: usize> From<Vec<u8>> for InlineBytes<N> {
    fn from(value: Vec<u8>) -> Self {
        Self::from_vec(value)
    }
}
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

/// Pre-validated `GAMJAT02` branch offset directory and inline key ordering proof.
#[derive(Clone)]
pub(crate) struct BranchDirectory {
    pub(crate) offsets: [u16; BRANCH_MAX_CHILDREN],
    pub(crate) inline_verified: bool,
}

/// Validate canonical `GAMJAT02` branch structure (child entry bounds, addresses, exact body length)
/// and build the fixed-width entry offset directory once per page load. Returns `inline_verified == true`
/// iff every separator key is `Key::Inline` and strictly increasing.
pub(crate) fn verify_branch_structure(
    page: &[u8; crate::PAGE_BYTES],
    header: Header,
) -> Result<BranchDirectory> {
    #[cfg(test)]
    BRANCH_STRUCT_CHECKS.with(|c| c.set(c.get() + 1));
    if header.kind != codec::BRANCH
        || header.level == 0
        || usize::from(header.level) >= MAX_DEPTH
        || header.count == 0
        || header.count > BRANCH_MAX_CHILDREN
    {
        return Err(corrupt("invalid branch header"));
    }
    let body = &page[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
    let mut decoder = Decoder::new(body);
    let mut offsets = [0u16; BRANCH_MAX_CHILDREN];
    let mut all_inline = true;
    let mut prev_inline: Option<&[u8]> = None;
    for offset_slot in offsets.iter_mut().take(header.count) {
        *offset_slot = decoder.position() as u16;
        let key = KeyRef::decode(&mut decoder)?;
        match key {
            KeyRef::Inline(bytes) => {
                if let Some(prev) = prev_inline
                    && prev >= bytes
                {
                    return Err(corrupt("node keys are not strictly ordered"));
                }
                prev_inline = Some(bytes);
            }
            KeyRef::External { .. } => {
                all_inline = false;
                prev_inline = None;
            }
        }
        decoder.address()?;
    }
    decoder.finish()?;
    Ok(BranchDirectory {
        offsets,
        inline_verified: all_inline,
    })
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
    pub fn min_max(&self) -> Option<(&Key, &Key)> {
        match self {
            Self::Leaf(entries) => Some((&entries.first()?.key, &entries.last()?.key)),
            Self::Branch { children, .. } => Some((&children.first()?.min, &children.last()?.min)),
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
                    let key = KeyRef::decode(&mut d)?;
                    if tags[index] != key.tag() {
                        return Err(corrupt("leaf key tag mismatch"));
                    }
                    let key = key.owned();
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
                if !page
                    .branch_directory()
                    .is_some_and(|dir| dir.inline_verified)
                {
                    for pair in children.windows(2) {
                        if pair[0].min.compare_key(reader, &pair[1].min)?
                            != std::cmp::Ordering::Less
                        {
                            return Err(corrupt("branch minimum keys are not strictly ordered"));
                        }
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

#[cfg(test)]
std::thread_local! {
    static BRANCH_STRUCT_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn branch_structure_checks() -> usize {
    BRANCH_STRUCT_CHECKS.with(std::cell::Cell::get)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        PAGE_BYTES,
        device::Group,
        tree::{Mutation, Tree},
    };

    #[test]
    fn inline_key_value_borrowed_lookup_and_roundtrip() -> Result<()> {
        assert!(std::mem::size_of::<Key>() <= 72);
        assert!(std::mem::size_of::<Value>() <= 64);

        // Verify compact InlineBytes storage vs Heap fallback boundaries for both Key(62) and Value(54).
        let k_compact = KeyRef::Inline(&[b'k'; 62]).owned();
        let k_heap = KeyRef::Inline(&[b'k'; 63]).owned();
        assert!(matches!(k_compact, Key::Inline(InlineBytes::Inline { .. })));
        assert!(matches!(k_heap, Key::Inline(InlineBytes::Heap(_))));
        assert_ne!(k_compact, k_heap);
        assert_eq!(
            KeyRef::Inline(&[b'k'; 62]).owned(),
            Key::Inline(InlineBytes::Heap(vec![b'k'; 62]))
        );

        let v_compact = ValueRef::Inline(&[b'v'; 54]).owned();
        let v_heap = ValueRef::Inline(&[b'v'; 55]).owned();
        assert!(matches!(
            v_compact,
            Value::Inline(InlineBytes::Inline { .. })
        ));
        assert!(matches!(v_heap, Value::Inline(InlineBytes::Heap(_))));
        assert_eq!(
            ValueRef::Inline(&[b'v'; 54]).owned(),
            Value::Inline(InlineBytes::Heap(vec![b'v'; 54]))
        );

        // Full tree roundtrip across empty, compact inline, heap inline (up to 256), packed, and external.
        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("tree-inline"), 32 << 20)?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"p/00-empty".to_vec(), Vec::new()),
            (b"p/01-v54".to_vec(), vec![1u8; 54]),
            (b"p/02-v55".to_vec(), vec![2u8; 55]),
            (vec![b'p'; 62], vec![3u8; 256]),
            (vec![b'q'; 63], vec![4u8; PAGE_BYTES]),
            (vec![b'r'; 256], vec![5u8; 6000]),
            (vec![b's'; 4096], vec![6u8; 17]),
        ];
        let mut tree = Tree::empty();
        for (k, v) in &rows {
            tree = tree.insert(&mut group, k, v)?;
        }

        // Identical inline insert is a no-op without extra page writes or inline read copies.
        let before_copies = Value::inline_read_copies();
        let before_tail = group.stats().devices[0].append_tail;
        let same = tree.insert(&mut group, b"p/01-v54", &[1u8; 54])?;
        assert_eq!(same, tree);
        assert_eq!(Value::inline_read_copies(), before_copies);
        assert_eq!(group.stats().devices[0].append_tail, before_tail);

        // Point lookup + visit_inline_sorted + Cursor::next_where + visit_prefix_changes.
        for (k, v) in &rows {
            assert_eq!(tree.get(&group, k)?.as_deref(), Some(v.as_slice()));
        }
        let sorted_keys: Vec<&[u8]> = vec![b"p/00-empty", b"p/01-v54", b"p/02-v55"];
        let mut visited = Vec::new();
        tree.visit_inline_sorted(&group, &sorted_keys, |idx, val| {
            visited.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })?;
        assert_eq!(
            visited,
            vec![
                (0, Some(Vec::new())),
                (1, Some(vec![1u8; 54])),
                (2, Some(vec![2u8; 55])),
            ]
        );

        let mut cursor = tree.cursor(None)?;
        let mut filtered = Vec::new();
        while let Some((k, v)) = cursor.next_where(&group, |k| k.starts_with(b"p/01"))? {
            filtered.push((k, v));
        }
        assert_eq!(filtered, vec![(b"p/01-v54".to_vec(), vec![1u8; 54])]);

        // Prefix delta with inline values avoids inline read copies and captures all changes.
        let next = tree.apply_batch(
            &mut group,
            &[
                Mutation {
                    key: b"p/01-v54",
                    value: Some(&[9u8; 40]),
                },
                Mutation {
                    key: b"p/02-v55",
                    value: None,
                },
                Mutation {
                    key: b"p/03-new",
                    value: Some(&[8u8; 200]),
                },
            ],
        )?;
        let mut delta = Vec::new();
        let before_delta_copies = Value::inline_read_copies();
        tree.visit_prefix_changes(&group, &next, &group, b"p/", |k, v| {
            delta.push((k.to_vec(), v.map(<[u8]>::to_vec)));
            Ok(())
        })?;
        assert_eq!(Value::inline_read_copies(), before_delta_copies);
        assert_eq!(
            delta,
            vec![
                (b"p/01-v54".to_vec(), Some(vec![9u8; 40])),
                (b"p/02-v55".to_vec(), None),
                (b"p/03-new".to_vec(), Some(vec![8u8; 200])),
            ]
        );
        Ok(())
    }

    #[test]
    fn wiskey_inline_threshold_spills_8kib_to_address_and_keeps_128b_inline() -> Result<()> {
        const { assert!(crate::tree::WISK_KEY_INLINE_MAX_BYTES <= PAGE_BYTES) };
        assert_eq!(crate::tree::WISK_KEY_INLINE_MAX_BYTES, INLINE);

        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("wiskey"), 32 << 20)?;
        let small_val = vec![0x11u8; 128];
        let large_val = vec![0x88u8; 8192];

        let mut tree = Tree::empty();
        tree = tree.insert(&mut group, b"meta/small", &small_val)?;
        tree = tree.insert(&mut group, b"meta/large", &large_val)?;

        // Inspect decoded leaf entries directly: 128 B is Inline, 8 KiB is External Address.
        let root_addr = tree.root().expect("non-empty tree root");
        let root_page = group.read_verified_page(root_addr)?;
        let Node::Leaf(entries) = Node::decode(&group, &root_page)? else {
            panic!("expected single leaf root");
        };
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries[0].value,
            Value::External { length: 8192, .. }
        ));
        assert!(
            matches!(entries[1].value, Value::Inline(ref b) if b.as_slice() == small_val.as_slice())
        );

        // `visit_prefix_value_headers` returns inline 128 B slice and None + length for 8 KiB overflow.
        let mut headers = Vec::new();
        tree.visit_prefix_value_headers(&group, b"meta/", |key, len, inline| {
            headers.push((key.to_vec(), len, inline.map(<[u8]>::to_vec)));
            Ok(())
        })?;
        assert_eq!(
            headers,
            vec![
                (b"meta/large".to_vec(), 8192, None),
                (b"meta/small".to_vec(), 128, Some(small_val.clone())),
            ]
        );
        assert_eq!(tree.get(&group, b"meta/small")?, Some(small_val));
        assert_eq!(tree.get(&group, b"meta/large")?, Some(large_val));
        Ok(())
    }
}
