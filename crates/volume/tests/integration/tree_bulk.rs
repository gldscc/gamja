use crate::tree_support::Pages;
use std::collections::BTreeSet;
use volume::{
    Address, Error, PAGE_BYTES, Result,
    page::{PageRead, PageWrite},
    tree::{BulkEstimate, Tree},
};

#[test]
fn sorted_bulk_load_uses_linear_packed_pages_and_supports_streaming_rewrite() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u32..5000).map(|n| Ok((n.to_be_bytes().to_vec(), vec![n as u8; 24]))),
    )?;
    assert!(pages.pages.len() < 100, "bulk pages={}", pages.pages.len());
    assert_eq!(
        tree.get(&pages, &4999u32.to_be_bytes())?,
        Some(vec![4999u32 as u8; 24])
    );
    let start = pages.pages.len();
    let rewritten = tree.rewrite(&mut pages)?;
    assert!(pages.pages.len() - start < 100);
    let mut reached = BTreeSet::new();
    rewritten.visit_pages(&pages, |address| {
        reached.insert(Pages::index(address)?);
        Ok(())
    })?;
    assert!(reached.iter().all(|index| *index >= start));
    let mut left = tree.cursor(None)?;
    let mut right = rewritten.cursor(None)?;
    loop {
        let a = left.next(&pages)?;
        let b = right.next(&pages)?;
        assert_eq!(a, b);
        if a.is_none() {
            break;
        }
    }
    Ok(())
}

#[test]
fn bulk_overflow_extent_rewrite_estimate_sorted_lookups_and_bad_input_rejection() -> Result<()> {
    // 1. Bulk load rejects duplicate/unsorted input and handles empty input cleanly.
    {
        let mut pages = Pages::default();
        assert_eq!(
            Tree::bulk_load(&mut pages, std::iter::empty())?,
            Tree::empty()
        );
        assert!(matches!(
            Tree::bulk_load(
                &mut pages,
                [Ok((b"b".to_vec(), vec![])), Ok((b"a".to_vec(), vec![]))]
            ),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            Tree::bulk_load(
                &mut pages,
                [Ok((b"a".to_vec(), vec![])), Ok((b"a".to_vec(), vec![]))]
            ),
            Err(Error::InvalidArgument(_))
        ));
    }

    // 2. Large overflow keys and values are all reachable and old roots remain independent.
    {
        let mut pages = Pages::default();
        let tree = Tree::bulk_load(
            &mut pages,
            (0u16..24).map(|n| {
                let mut key = vec![2; 8192];
                key[..2].copy_from_slice(&n.to_be_bytes());
                Ok((key, vec![n as u8; 65536]))
            }),
        )?;
        let mut reached = BTreeSet::new();
        tree.visit_pages(&pages, |address| {
            reached.insert(address);
            Ok(())
        })?;
        assert_eq!(reached.len(), pages.pages.len());
        let old = tree;
        let key = vec![0; 8192];
        let new = tree.insert(&mut pages, &key, b"new")?;
        assert_eq!(old.get(&pages, &key)?, None);
        assert_eq!(new.get(&pages, &key)?, Some(b"new".to_vec()));
    }

    // 3. Extent rewrite copies only intersecting chains and preserves untouched pages.
    {
        #[derive(Clone, Default)]
        struct Extents(Vec<[u8; PAGE_BYTES]>);
        impl PageRead for Extents {
            fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
                let slot = address.segment as usize * 4 + address.offset as usize / PAGE_BYTES - 1;
                Ok(self.0[slot])
            }
        }
        impl PageWrite for Extents {
            fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
                let index = self.0.len();
                self.0.push(*page);
                Ok(Address {
                    device: 1,
                    generation: 1,
                    segment: (index / 4) as u64,
                    offset: ((index % 4 + 1) * PAGE_BYTES) as u32,
                })
            }
        }

        let mut source = Extents::default();
        let tree = Tree::bulk_load(
            &mut source,
            (0..12).map(|id| {
                let value_len = if id % 2 == 0 { 8500 } else { PAGE_BYTES };
                Ok((vec![id; 8192], vec![id + 1; value_len]))
            }),
        )?;
        let expected = tree.scan(&source, None, 12)?.entries;
        for segment in [1, 2] {
            let victim = Address {
                device: 1,
                generation: 1,
                segment,
                offset: PAGE_BYTES as u32,
            };
            let mut writer = source.clone();
            let start = writer.0.len();
            let (full_bound, bound) = tree.rewrite_page_bounds(&source, victim)?;
            assert!(bound < full_bound);
            let rewritten = tree.rewrite_extent(&source, &mut writer, victim)?;
            assert!((writer.0.len() - start) as u64 <= bound);
            let mut shared = false;
            rewritten.visit_pages(&writer, |page| {
                assert_ne!(page.segment, victim.segment);
                shared |= page.segment as usize * 4 + page.offset as usize / PAGE_BYTES <= start;
                Ok(())
            })?;
            assert!(shared);
            assert_eq!(rewritten.scan(&writer, None, 12)?.entries, expected);
        }
    }

    // 4. BulkEstimate upper bound covers mixed leaf fill and overflow shapes without retaining rows.
    for count in [0u32, 1, 14, 127] {
        for shape in 0..4 {
            let mut estimate = BulkEstimate::default();
            let rows = (0..count).map(|n| {
                let mut key = n.to_be_bytes().to_vec();
                key.resize(
                    match shape {
                        0 => 4,
                        1 => 256,
                        2 => 8192,
                        _ => n as usize % 512 + 4,
                    },
                    9,
                );
                let value = vec![
                    7;
                    match shape {
                        0 => 0,
                        1 => 256,
                        2 => 65536,
                        _ => n as usize % 8192,
                    }
                ];
                estimate.add(key.len(), value.len()).unwrap();
                Ok((key, value))
            });
            let mut pages = Pages::default();
            Tree::bulk_load(&mut pages, rows)?;
            assert!(estimate.pages_upper_bound()? >= pages.pages.len() as u64);
            assert_eq!(estimate.entries(), count as u64);
        }
    }

    // 5. Sorted inline lookups share pages, preserve hits/misses/duplicates, and reject unsorted keys.
    let mut pages = Pages::default();
    let tree = Tree::bulk_load(
        &mut pages,
        (0u32..4096).map(|n| Ok(((n * 2).to_be_bytes().to_vec(), vec![n as u8; 128]))),
    )?;
    let mut queries = Vec::new();
    for n in [0u32, 120, 500, 996, 2048, 2254, 3099, 5558, 8190, 9000] {
        for delta in [0, 0, 1, 2] {
            queries.push((n + delta).to_be_bytes());
        }
    }
    let keys: Vec<_> = queries.iter().map(|key| key.as_slice()).collect();
    pages.reads.set(0);
    let expected = keys
        .iter()
        .map(|key| tree.get(&pages, key))
        .collect::<Result<Vec<_>>>()?;
    let scalar_reads = pages.reads.get();
    pages.reads.set(0);
    let mut actual = Vec::new();
    tree.visit_inline_sorted(&pages, &keys, |index, value| {
        assert_eq!(index, actual.len());
        actual.push(value.map(<[u8]>::to_vec));
        Ok(())
    })?;
    assert_eq!(actual, expected);
    assert!(2 * pages.reads.get() < scalar_reads);
    assert!(matches!(
        tree.visit_inline_sorted(&pages, &[b"b", b"a"], |_, _| Ok(())),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
