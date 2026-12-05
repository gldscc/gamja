//! Borrow inline fields from one validated page. Point reads never retain ancestor pages.
use super::{
    MAX_DEPTH, SortedValue,
    codec::{self, Decoder, Header},
    node::{self, KeyRef, ValueRef},
    path::Bounds,
    simd,
};
use crate::Error;
use crate::{
    Address, Result,
    page::{PageRead, VerifiedPage},
};
use std::{cmp::Ordering, ops::ControlFlow};

// Two external-key scratch buffers and overflow walks, old/new inline bounds and margin.
const _: () = assert!(
    2 * super::MAX_KEY_BYTES
        + 2 * super::overflow::MAX_PAGES * std::mem::size_of::<Address>()
        + 4 * node::INLINE
        + 4096
        <= super::POINT_WORKING_BYTES
);

struct BranchPage<'a> {
    body: &'a [u8],
    header: Header,
    offsets: &'a [u16; node::BRANCH_MAX_CHILDREN],
}
const _: () = assert!(std::mem::size_of::<BranchPage<'static>>() <= 256);

#[cfg(test)]
std::thread_local! {
    static BRANCH_LINEAR_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn branch_linear_decodes() -> usize {
    BRANCH_LINEAR_DECODES.with(std::cell::Cell::get)
}

impl<'a> BranchPage<'a> {
    fn checked<R: PageRead + ?Sized>(
        reader: &R,
        bytes: &'a VerifiedPage,
        bounds: &Bounds,
    ) -> Result<Self> {
        let header = node::header(bytes)?;
        if header.kind != codec::BRANCH {
            return Err(Error::corruption("expected branch page"));
        }
        let dir = bytes
            .branch_directory()
            .ok_or_else(|| Error::corruption("missing branch directory proof"))?;
        let body = &bytes.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        let page = Self {
            body,
            header,
            offsets: &dir.offsets,
        };
        if dir.inline_verified {
            // Structure, entry offsets, and strict inline key ordering were already verified
            // once in `VerifiedPage::new` / `MemoizedPage::verified_arc`; only O(1) parent bounds remain.
            if bounds.minimum.is_some() || bounds.upper.is_some() {
                let first = page.key(0)?;
                let last = page.key(header.count - 1)?;
                bounds.validate_keys(reader, &first, &last)?;
            }
        } else {
            #[cfg(test)]
            BRANCH_LINEAR_DECODES.with(|c| c.set(c.get() + 1));
            let first = page.key(0)?;
            let mut previous = first;
            for index in 1..header.count {
                let key = page.key(index)?;
                if key.compare_key(reader, &previous)? != Ordering::Greater {
                    return Err(Error::corruption("node keys are not strictly ordered"));
                }
                previous = key;
            }
            bounds.validate_keys(reader, &first, &previous)?;
        }
        Ok(page)
    }

    fn at(&self, index: usize) -> Decoder<'a> {
        Decoder::new(&self.body[self.offsets[index] as usize..])
    }

    fn key(&self, index: usize) -> Result<KeyRef<'a>> {
        KeyRef::decode(&mut self.at(index))
    }

    // First separator key > target for branch child selection.
    fn position<R: PageRead + ?Sized>(&self, reader: &R, target: &[u8]) -> Result<usize> {
        let (mut low, mut high) = (0, self.header.count);
        while low < high {
            let middle = low + (high - low) / 2;
            let order = self.key(middle)?.compare(reader, target)?;
            if order != Ordering::Greater {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    }
}

struct LeafView<'a> {
    count: usize,
    tags_padded: &'a [u8],
    offsets_bytes: &'a [u8],
    kv_data: &'a [u8],
}
const _: () = assert!(std::mem::size_of::<LeafView<'static>>() <= 256);

impl<'a> LeafView<'a> {
    fn checked<R: PageRead + ?Sized>(
        reader: &R,
        bytes: &'a VerifiedPage,
        bounds: &Bounds,
    ) -> Result<Self> {
        let header = node::header(bytes)?;
        if header.kind != codec::LEAF {
            return Err(Error::corruption("expected leaf page"));
        }
        let count = header.count;
        let tags_len = codec::leaf_tags_len(count);
        let kv_start = tags_len + 2 * count;
        let body = &bytes.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        if body.len() < kv_start {
            return Err(Error::corruption(
                "leaf body shorter than tag/offset directory",
            ));
        }
        let view = Self {
            count,
            tags_padded: &body[..tags_len],
            offsets_bytes: &body[tags_len..kv_start],
            kv_data: &body[kv_start..],
        };
        if bytes.inline_leaf_verified() {
            // Structure, tags, offsets, and strict inline key ordering were already verified
            // once in `VerifiedPage::new` / `MemoizedPage::verified`; only O(1) parent bounds remain.
            if bounds.minimum.is_some() || bounds.upper.is_some() {
                let first = view.key(0)?;
                let last = view.key(count - 1)?;
                bounds.validate_keys(reader, &first, &last)?;
            }
        } else {
            // Leaf contains at least one `Key::External`: validate full key ordering with `reader`.
            let first = view.key(0)?;
            let mut previous = first;
            for index in 1..count {
                let key = view.key(index)?;
                if key.compare_key(reader, &previous)? != Ordering::Greater {
                    return Err(Error::corruption("node keys are not strictly ordered"));
                }
                previous = key;
            }
            bounds.validate_keys(reader, &first, &previous)?;
        }
        Ok(view)
    }

    #[inline]
    fn offset(&self, index: usize) -> usize {
        let start = 2 * index;
        u16::from_le_bytes([self.offsets_bytes[start], self.offsets_bytes[start + 1]]) as usize
    }

    #[inline]
    fn decoder_at(&self, index: usize) -> Decoder<'a> {
        Decoder::new(&self.kv_data[self.offset(index)..])
    }

    #[inline]
    fn key(&self, index: usize) -> Result<KeyRef<'a>> {
        KeyRef::decode(&mut self.decoder_at(index))
    }

    fn value<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        target: &[u8],
    ) -> Result<Option<ValueRef<'a>>> {
        let target_tag = simd::target_key_tag(target);
        let flow = simd::scan_tags(
            self.tags_padded,
            self.count,
            target_tag,
            |index| -> Result<ControlFlow<ValueRef<'a>>> {
                let mut decoder = self.decoder_at(index);
                let key = KeyRef::decode(&mut decoder)?;
                let matched = match key {
                    KeyRef::Inline(bytes) => bytes == target,
                    KeyRef::External { length, .. } => {
                        length == target.len() && key.compare(reader, target)? == Ordering::Equal
                    }
                };
                if matched {
                    return Ok(ControlFlow::Break(ValueRef::decode(&mut decoder)?));
                }
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(match flow {
            ControlFlow::Break(value) => Some(value),
            ControlFlow::Continue(()) => None,
        })
    }
}

fn descend_to_leaf<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: &[u8],
) -> Result<(VerifiedPage, Bounds)> {
    let mut address = root;
    let mut bounds = Bounds::default();
    let mut expected = None;
    let mut ancestors = [None; MAX_DEPTH];
    for depth in 0..MAX_DEPTH {
        codec::address(address)?;
        if ancestors[..depth].contains(&Some(address)) {
            return Err(Error::corruption("tree depth limit or child-pointer cycle"));
        }
        ancestors[depth] = Some(address);
        let bytes = reader.read_verified_page(address)?;
        let header = node::header(&bytes)?;
        if expected.is_some_and(|level| level != header.level) {
            return Err(Error::corruption("child level does not follow parent"));
        }
        if header.kind == codec::LEAF {
            return Ok((bytes, bounds));
        }
        let branch = BranchPage::checked(reader, &bytes, &bounds)?;
        let index = branch.position(reader, target)?.saturating_sub(1);
        let mut decoder = branch.at(index);
        let minimum = KeyRef::decode(&mut decoder)?.owned();
        address = decoder.address()?;
        let upper = if index + 1 < branch.header.count {
            Some(branch.key(index + 1)?.owned())
        } else {
            bounds.upper.take()
        };
        bounds = Bounds {
            minimum: Some(minimum),
            upper,
        };
        expected = Some(branch.header.level - 1);
    }
    Err(Error::corruption("tree depth limit or child-pointer cycle"))
}

pub(super) fn get<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: &[u8],
    reserve_value: impl FnOnce(usize) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    let (bytes, bounds) = descend_to_leaf(reader, root, target)?;
    let leaf = LeafView::checked(reader, &bytes, &bounds)?;
    let Some(value) = leaf.value(reader, target)? else {
        return Ok(None);
    };
    let length = match value {
        ValueRef::Inline(bytes) => bytes.len(),
        ValueRef::External { length, .. } => length,
        ValueRef::Packed { .. } => crate::PAGE_BYTES,
    };
    reserve_value(length)?;
    Ok(Some(value.read(reader)?))
}

pub(super) fn get_with<R: PageRead + ?Sized, T>(
    reader: &R,
    root: Address,
    target: &[u8],
    reserve_overflow: impl FnOnce(usize) -> Result<()>,
    visit: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<Option<T>> {
    let (bytes, bounds) = descend_to_leaf(reader, root, target)?;
    let leaf = LeafView::checked(reader, &bytes, &bounds)?;
    let Some(value) = leaf.value(reader, target)? else {
        return Ok(None);
    };
    match value {
        ValueRef::Inline(inline) => visit(inline).map(Some),
        ValueRef::External { length, first } => {
            reserve_overflow(length)?;
            let payload = super::overflow::read(reader, first, length, codec::VALUE_BLOB)?;
            visit(&payload).map(Some)
        }
        ValueRef::Packed { page, digest } => {
            reserve_overflow(crate::PAGE_BYTES)?;
            let payload = node::read_packed(reader, page, &digest)?;
            visit(&payload).map(Some)
        }
    }
}

struct Lookup {
    address: Address,
    bounds: Bounds,
    level: Option<u8>,
    keys: std::ops::Range<usize>,
}

pub(super) fn batch_working_bytes(queries: usize) -> usize {
    // The disjoint frontier has at most one job per query. Each job owns up to two inline keys.
    super::POINT_WORKING_BYTES + queries * (std::mem::size_of::<Lookup>() + 2 * node::INLINE + 128)
}

pub(super) fn visit_sorted<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    keys: &[&[u8]],
    mut visit: impl FnMut(usize, SortedValue<'_>) -> Result<()>,
) -> Result<()> {
    let mut pending = Vec::with_capacity(keys.len());
    pending.push(Lookup {
        address: root,
        bounds: Bounds::default(),
        level: None,
        keys: 0..keys.len(),
    });
    while let Some(job) = pending.pop() {
        codec::address(job.address)?;
        let bytes = reader.read_verified_page(job.address)?;
        let header = node::header(&bytes)?;
        // Valid children decrease a bounded level, which also rules out cycles.
        if job.level.is_some_and(|level| level != header.level) {
            return Err(Error::corruption("child level does not follow parent"));
        }
        if header.kind == codec::LEAF {
            let leaf = LeafView::checked(reader, &bytes, &job.bounds)?;
            for (i, key) in keys
                .iter()
                .enumerate()
                .take(job.keys.end)
                .skip(job.keys.start)
            {
                let value = match leaf.value(reader, key)? {
                    Some(ValueRef::Inline(bytes)) => SortedValue::Inline(bytes),
                    None => SortedValue::Missing,
                    Some(ValueRef::External { .. } | ValueRef::Packed { .. }) => {
                        SortedValue::Overflow
                    }
                };
                visit(i, value)?;
            }
            continue;
        }

        let branch = BranchPage::checked(reader, &bytes, &job.bounds)?;
        let frontier = pending.len();
        let limit = job.keys.end;
        let mut start = job.keys.start;
        while start < limit {
            let child = branch.position(reader, keys[start])?.saturating_sub(1);
            let mut decoder = branch.at(child);
            let minimum = KeyRef::decode(&mut decoder)?.owned();
            let address = decoder.address()?;
            let (end, upper) = if child + 1 < branch.header.count {
                let boundary = branch.key(child + 1)?;
                let mut low = start + 1;
                let mut high = limit;
                while low < high {
                    let middle = low + (high - low) / 2;
                    if boundary.compare(reader, keys[middle])? == Ordering::Greater {
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                (low, Some(boundary.owned()))
            } else {
                (limit, job.bounds.upper.clone())
            };
            pending.push(Lookup {
                address,
                bounds: Bounds {
                    minimum: Some(minimum),
                    upper,
                },
                level: Some(branch.header.level - 1),
                keys: start..end,
            });
            start = end;
        }
        pending[frontier..].reverse();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, PAGE_BYTES, Store, device::Group, tree::Tree};

    #[test]
    fn branch_page_memoized_directory_skips_linear_redecode_and_validates_external() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("branch-memo.img"), 32 << 20)?,
            Limits::default(),
        )?;

        // Insert enough keys to guarantee multi-level BranchPages.
        store.transaction(|tx| {
            for i in 0..450u32 {
                let key = format!("k/{i:05}");
                let val = vec![(i % 251) as u8; 160];
                tx.put(key.as_bytes(), &val)?;
            }
            Ok(())
        })?;
        // Include an external (> 256B) separator key in a fresh branch test too.
        let snap = store.snapshot()?;
        assert!(snap.get(b"k/00000")?.is_some());

        // Warm all branch & leaf pages via a first pass.
        for i in (0..450u32).step_by(25) {
            let key = format!("k/{i:05}");
            assert!(snap.get(key.as_bytes())?.is_some());
        }

        let before_branch_checks = node::branch_structure_checks();
        let before_linear = branch_linear_decodes();
        let before_checksums = codec::checksum_checks();
        let before_reads = crate::device::read_syscalls();

        for i in (0..450u32).step_by(25) {
            let key = format!("k/{i:05}");
            let val = snap.get(key.as_bytes())?.expect("existing key");
            assert_eq!(val.len(), 160);
        }
        assert_eq!(node::branch_structure_checks(), before_branch_checks);
        assert_eq!(branch_linear_decodes(), before_linear);
        assert_eq!(codec::checksum_checks(), before_checksums);
        assert_eq!(crate::device::read_syscalls(), before_reads);

        // External (> 256B) keys in a BranchPage still validate cleanly and preserve strict ordering.
        let mut ext_group = Group::create_image(dir.path().join("branch-ext.img"), 32 << 20)?;
        let mut ext_tree = Tree::empty();
        for i in 0..30u32 {
            let mut key = vec![b'e'; 300];
            key[..4].copy_from_slice(&i.to_be_bytes());
            ext_tree = ext_tree.insert(&mut ext_group, &key, &[i as u8; 200])?;
        }
        let root_addr = ext_tree.root().expect("branch root");
        let root_page = ext_group.read_verified_page(root_addr)?;
        assert_eq!(root_page.header().kind, codec::BRANCH);
        assert!(
            !root_page
                .branch_directory()
                .expect("branch dir")
                .inline_verified
        );
        let before_ext_linear = branch_linear_decodes();
        let mut probe = vec![b'e'; 300];
        probe[..4].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(ext_tree.get(&ext_group, &probe)?, Some(vec![17u8; 200]));
        assert!(branch_linear_decodes() > before_ext_linear);

        // Tampering with a BranchPage payload fails VerifiedPage validation closed.
        let mut bad_bytes = *root_page.bytes();
        bad_bytes[PAGE_BYTES - 1] ^= 0xFF;
        assert!(VerifiedPage::new(bad_bytes).is_err());
        Ok(())
    }
}
