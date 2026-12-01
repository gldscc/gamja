use crate::{
    support::{create_store, inline_tag, recompute_checksum},
    tree_support::Pages,
};
use volume::{
    Error, Limits, PAGE_BYTES, Result,
    page::{PageRead, PageWrite, VerifiedPage},
    tree::Tree,
};

const HEADER: usize = 64;

#[test]
fn leaf_tag_offset_and_tag_padding_corruption_are_rejected() -> Result<()> {
    let mut pages = Pages::default();
    let mut tree = Tree::empty();
    for i in 0u8..20 {
        tree = tree.insert(&mut pages, &[b'k', i], &[i; 4])?;
    }
    let original = pages.pages[Pages::index(tree.root().unwrap())?];
    assert!(
        &original[..8] == b"GAMJAT02" && original[8..10] == 2u16.to_le_bytes() && original[10] == 1
    );
    let count = u16::from_le_bytes(original[12..14].try_into().unwrap()) as usize;
    assert_eq!(count, 20);
    let tags_len = count.next_multiple_of(32);

    let assert_corrupt = |pages: &mut Pages, mut mutated: [u8; PAGE_BYTES], label: &str| {
        recompute_checksum(&mut mutated);
        assert!(
            matches!(VerifiedPage::new(mutated), Err(Error::Corruption(_))),
            "{label}"
        );
        let corrupt_tree = Tree::new(Some(pages.append_page(&mutated).unwrap()));
        assert!(matches!(
            corrupt_tree.get(pages, b"k\x00"),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            corrupt_tree.get(pages, b"missing"),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            corrupt_tree.visit_inline_sorted(pages, &[b"k\x00", b"missing"], |_, _| Ok(())),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            corrupt_tree.cursor(None).unwrap().next(pages),
            Err(Error::Corruption(_))
        ));
    };

    for slot in [0usize, 10, 19] {
        let mut m = original;
        m[HEADER + slot] ^= 0x01;
        assert_corrupt(&mut pages, m, "tag mismatch");
    }
    for slot in [20usize, 25, 31] {
        let mut m = original;
        m[HEADER + slot] = 0x01;
        assert_corrupt(&mut pages, m, "nonzero tag padding");
    }
    let off_base = HEADER + tags_len;
    type Mutate = fn(&mut [u8], usize);
    let mutations: [(&str, Mutate); 4] = [
        ("nonzero offsets[0]", |m, ob| {
            m[ob..ob + 2].copy_from_slice(&1u16.to_le_bytes())
        }),
        ("duplicate offset", |m, ob| {
            let prev = [m[ob + 8], m[ob + 9]];
            m[ob + 10..ob + 12].copy_from_slice(&prev);
        }),
        ("shifted offset", |m, ob| {
            let off = u16::from_le_bytes([m[ob + 14], m[ob + 15]]);
            m[ob + 14..ob + 16].copy_from_slice(&(off + 1).to_le_bytes());
        }),
        ("past-end offset", |m, ob| {
            m[ob + 38..ob + 40].copy_from_slice(&4000u16.to_le_bytes())
        }),
    ];
    for (label, mutate) in mutations {
        let mut m = original;
        mutate(&mut m, off_base);
        assert_corrupt(&mut pages, m, label);
    }
    let mut bad = [0u8; PAGE_BYTES];
    bad[..8].copy_from_slice(b"GAMJAT02");
    bad[8..10].copy_from_slice(&2u16.to_le_bytes());
    bad[10] = 1;
    bad[12..14].copy_from_slice(&365u16.to_le_bytes());
    bad[14..16].copy_from_slice(&4032u16.to_le_bytes());
    assert_corrupt(&mut pages, bad, "count > LEAF_MAX_ENTRIES");
    Ok(())
}

#[test]
fn external_key_digest0_tag_filtering_avoids_miss_overflow_reads_and_handles_collisions()
-> Result<()> {
    let make_ext_key = |seed: u32, prefix: u8| {
        let mut k = vec![prefix; 512];
        k[1..5].copy_from_slice(&seed.to_be_bytes());
        k
    };
    let k1 = make_ext_key(1, b'b');
    let tag1 = blake3::hash(&k1).as_bytes()[0];
    let k_miss_diff_tag = (2u32..10_000)
        .map(|s| make_ext_key(s, b'b'))
        .find(|k| blake3::hash(k).as_bytes()[0] != tag1)
        .unwrap();
    let k2_same_tag = (2u32..10_000)
        .map(|s| make_ext_key(s, b'c'))
        .find(|k| blake3::hash(k).as_bytes()[0] == tag1)
        .unwrap();
    let k_miss_same_tag = (2u32..10_000)
        .map(|s| make_ext_key(s, b'd'))
        .find(|k| blake3::hash(k).as_bytes()[0] == tag1)
        .unwrap();

    let mut pages = Pages::default();
    let single = Tree::empty().insert(&mut pages, &k1, b"v1")?;
    assert_eq!(
        pages.pages[Pages::index(single.root().unwrap())?][HEADER],
        tag1
    );
    pages.reads.set(0);
    assert_eq!(
        (
            single.get(&pages, &k_miss_diff_tag)?,
            pages.reads.get(),
            single.get(&pages, &k1)?
        ),
        (None, 1, Some(b"v1".to_vec()))
    );

    let mixed =
        single
            .insert(&mut pages, b"a_inline", b"vi")?
            .insert(&mut pages, &k2_same_tag, b"v2")?;
    let mixed_bytes = pages.pages[Pages::index(mixed.root().unwrap())?];
    assert_eq!(
        (
            mixed_bytes[HEADER],
            mixed_bytes[HEADER + 1],
            mixed_bytes[HEADER + 2]
        ),
        (inline_tag(b"a_inline"), tag1, tag1)
    );
    assert_eq!(
        (
            mixed.get(&pages, b"a_inline")?,
            mixed.get(&pages, &k1)?,
            mixed.get(&pages, &k2_same_tag)?,
            mixed.get(&pages, &k_miss_same_tag)?,
            mixed.get(&pages, &k_miss_diff_tag)?
        ),
        (
            Some(b"vi".to_vec()),
            Some(b"v1".to_vec()),
            Some(b"v2".to_vec()),
            None,
            None
        )
    );

    let (mut cursor, mut rows) = (mixed.cursor(None)?, Vec::new());
    while let Some(pair) = cursor.next(&pages)? {
        rows.push(pair);
    }
    assert_eq!(
        rows,
        vec![
            (b"a_inline".to_vec(), b"vi".to_vec()),
            (k1.clone(), b"v1".to_vec()),
            (k2_same_tag.clone(), b"v2".to_vec())
        ]
    );

    let mut bad_leaf = mixed_bytes;
    bad_leaf[HEADER + 1] ^= 1;
    recompute_checksum(&mut bad_leaf);
    let bad_root = pages.append_page(&bad_leaf)?;
    assert!(matches!(
        Tree::new(Some(bad_root)).get(&pages, &k1),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn cached_verified_inline_leaf_fast_path_reuses_proof_and_serves_hits_and_misses() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            &dir.path().join("simd-cache"),
            32 << 20,
            Limits {
                cache_bytes: 2 << 20,
                ..Limits::default()
            },
        );
        store.transaction(|tx| {
            for i in 0u32..512 {
                tx.put(&i.to_be_bytes(), &(i * 3).to_le_bytes())?;
            }
            Ok(())
        })?;
        let snapshot = store.snapshot()?;
        let tree = Tree::new(snapshot.root());
        for _round in 0..2 {
            for i in [0u32, 1, 15, 16, 31, 32, 255, 511] {
                assert_eq!(
                    snapshot.get(&i.to_be_bytes())?.as_deref(),
                    Some((i * 3).to_le_bytes().as_slice())
                );
            }
            for miss in [512u32, 999, u32::MAX] {
                assert!(snapshot.get(&miss.to_be_bytes())?.is_none());
            }
            let batch_keys: Vec<[u8; 4]> = [0u32, 32, 200, 511, 512, 1000]
                .into_iter()
                .map(u32::to_be_bytes)
                .collect();
            let key_refs: Vec<&[u8]> = batch_keys.iter().map(|k| k.as_slice()).collect();
            let mut results = Vec::new();
            tree.visit_inline_sorted(&snapshot, &key_refs, |idx, val| {
                assert_eq!(idx, results.len());
                results.push(val.map(<[u8]>::to_vec));
                Ok(())
            })?;
            assert_eq!(
                results,
                vec![
                    Some(0u32.to_le_bytes().to_vec()),
                    Some(96u32.to_le_bytes().to_vec()),
                    Some(600u32.to_le_bytes().to_vec()),
                    Some(1533u32.to_le_bytes().to_vec()),
                    None,
                    None
                ]
            );
        }
        let root_bytes = snapshot.read_page(snapshot.root().unwrap())?;
        assert!(&root_bytes[..8] == b"GAMJAT02" && root_bytes[8..10] == 2u16.to_le_bytes());
    }
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = vec![(Vec::new(), Vec::new())];
    for b in 0u8..=255 {
        rows.push((vec![b], Vec::new()));
    }
    for b in 0u8..71 {
        rows.push((vec![0xFF, b], Vec::new()));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let mut pages = Pages::default();
    let tree = Tree::bulk_load(&mut pages, rows.iter().cloned().map(Ok))?;
    let root_page = &pages.pages[Pages::index(tree.root().unwrap())?];
    assert_eq!(
        (
            root_page[10],
            u16::from_le_bytes(root_page[12..14].try_into().unwrap())
        ),
        (1, 328)
    );
    let split_tree = tree.insert(&mut pages, &[0xFF, 71], b"")?;
    assert_eq!(
        (
            pages.pages[Pages::index(split_tree.root().unwrap())?][10],
            split_tree.get(&pages, &[0xFF, 71])?
        ),
        (2, Some(Vec::new()))
    );
    for (k, v) in &rows {
        assert_eq!(tree.get(&pages, k)?, Some(v.clone()));
    }
    let zero_miss = (0u32..10_000)
        .map(|n| [b"miss", &n.to_be_bytes()[..]].concat())
        .find(|k| inline_tag(k) == 0)
        .unwrap();
    assert_eq!(tree.get(&pages, &zero_miss)?, None);

    let (mut reverse, mut rev_cursor) = (Vec::new(), tree.cursor_reverse(None)?);
    while let Some(pair) = rev_cursor.next(&pages)? {
        reverse.push(pair);
    }
    rows.reverse();
    assert_eq!(reverse, rows);
    Ok(())
}
