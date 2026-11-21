mod tree_support;
use tree_support::Pages;
use volume::{
    Address, Error, PAGE_BYTES, Result,
    page::PageWrite,
    tree::{MAX_DEPTH, MAX_KEY_BYTES, MAX_VALUE_BYTES, Tree},
};

const HEADER: usize = 64;
fn checksum(page: &mut [u8; PAGE_BYTES]) {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..16]);
    hash.update(&page[48..]);
    page[16..48].copy_from_slice(hash.finalize().as_bytes());
}
fn page(kind: u8, level: u8, count: u16, payload: &[u8]) -> [u8; PAGE_BYTES] {
    let mut page = [0; PAGE_BYTES];
    page[..8].copy_from_slice(b"GAMJAT01");
    page[8..10].copy_from_slice(&1u16.to_le_bytes());
    page[10] = kind;
    page[11] = level;
    page[12..14].copy_from_slice(&count.to_le_bytes());
    page[14..16].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    page[HEADER..HEADER + payload.len()].copy_from_slice(payload);
    checksum(&mut page);
    page
}
fn key(payload: &mut Vec<u8>, bytes: &[u8]) {
    payload.push(0);
    payload.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    payload.extend_from_slice(bytes);
}
fn entry(payload: &mut Vec<u8>, bytes: &[u8], value: &[u8]) {
    key(payload, bytes);
    payload.push(0);
    payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
    payload.extend_from_slice(value);
}
fn child(payload: &mut Vec<u8>, minimum: &[u8], address: Address) {
    key(payload, minimum);
    payload.extend_from_slice(&address.encode());
}

#[test]
fn point_lookup_validates_unselected_fields_before_returning_a_value_or_miss() -> Result<()> {
    let mut pages = Pages::default();
    let mut payload = Vec::new();
    entry(&mut payload, b"a", b"found");
    key(&mut payload, b"z");
    payload.push(2); // Invalid value tag in a different entry.
    payload.extend_from_slice(&0u32.to_le_bytes());
    let root = pages.append_page(&page(1, 0, 2, &payload))?;
    for key in [b"a".as_slice(), b"", b"missing", b"zz"] {
        assert!(matches!(
            Tree::new(Some(root)).get(&pages, key),
            Err(Error::Corruption(_))
        ));
    }
    assert!(matches!(
        Tree::new(Some(root)).visit_inline_sorted(&pages, &[b"a", b"zz"], |_, _| {
            panic!("a damaged leaf cannot publish either hit or miss")
        }),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn checksums_versions_lengths_and_large_counts_fail_with_bounded_reads() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::empty().insert(&mut pages, b"key", b"value")?;
    let root = tree.root().unwrap();
    let index = Pages::index(root)?;
    let original = pages.pages[index];
    for offset in [0usize, 8, 10, 15, 20, HEADER + 1, PAGE_BYTES - 1] {
        pages.pages[index] = original;
        pages.pages[index][offset] ^= 1;
        pages.reads.set(0);
        assert!(matches!(
            tree.get(&pages, b"key"),
            Err(Error::Corruption(_))
        ));
        assert_eq!(pages.reads.get(), 1);
    }
    pages.pages[index] = original;
    pages.pages[index][14..16].copy_from_slice(&u16::MAX.to_le_bytes());
    checksum(&mut pages.pages[index]);
    assert!(matches!(
        tree.get(&pages, b"key"),
        Err(Error::Corruption(_))
    ));
    pages.pages[index] = page(1, 0, u16::MAX, &[]);
    assert!(matches!(
        tree.get(&pages, b"key"),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn ordering_and_parent_minimum_upper_bound_violations_are_detected() -> Result<()> {
    let mut pages = Pages::default();
    let mut payload = Vec::new();
    entry(&mut payload, b"b", b"1");
    entry(&mut payload, b"a", b"2");
    let root = pages.append_page(&page(1, 0, 2, &payload))?;
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    let mut left = Vec::new();
    entry(&mut left, b"b", b"1");
    let leaf = pages.append_page(&page(1, 0, 1, &left))?;
    let mut parent = Vec::new();
    child(&mut parent, b"a", leaf);
    let root = pages.append_page(&page(2, 1, 1, &parent))?;
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"b"),
        Err(Error::Corruption(_))
    ));
    let mut left = Vec::new();
    entry(&mut left, b"a", b"1");
    entry(&mut left, b"z", b"2");
    let leaf = pages.append_page(&page(1, 0, 2, &left))?;
    let mut right = Vec::new();
    entry(&mut right, b"m", b"3");
    let right = pages.append_page(&page(1, 0, 1, &right))?;
    let mut parent = Vec::new();
    child(&mut parent, b"a", leaf);
    child(&mut parent, b"m", right);
    let root = pages.append_page(&page(2, 1, 2, &parent))?;
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"b"),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn pointer_cycles_unaligned_addresses_and_excess_depth_are_rejected() -> Result<()> {
    let mut pages = Pages::default();
    let root = Pages::address(0);
    let mut payload = Vec::new();
    child(&mut payload, b"a", root);
    pages.append_page(&page(2, 1, 1, &payload))?;
    pages.max_reads.set(MAX_DEPTH + 2);
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 1);
    let mut wrong = root;
    wrong.offset = 1;
    pages.reads.set(0);
    assert!(matches!(
        Tree::new(Some(wrong)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 0);
    let mut payload = Vec::new();
    child(&mut payload, b"a", root);
    pages.pages[0] = page(2, MAX_DEPTH as u8, 1, &payload);
    pages.reads.set(0);
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 1);
    let mut invalid = root;
    invalid.generation = 0;
    pages.reads.set(0);
    assert!(matches!(
        Tree::new(Some(invalid)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 0);
    Ok(())
}

#[test]
fn oversized_key_and_value_descriptors_do_not_trigger_unbounded_reads() -> Result<()> {
    let mut pages = Pages::default();
    let mut payload = Vec::new();
    payload.push(1);
    payload.extend_from_slice(&((MAX_KEY_BYTES + 1) as u16).to_le_bytes());
    let root = pages.append_page(&page(1, 0, 1, &payload))?;
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 1);
    let mut payload = Vec::new();
    key(&mut payload, b"a");
    payload.push(1);
    payload.extend_from_slice(&((MAX_VALUE_BYTES + 1) as u32).to_le_bytes());
    let root = pages.append_page(&page(1, 0, 1, &payload))?;
    pages.reads.set(0);
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 1);
    Ok(())
}

#[test]
fn cyclic_overflow_chain_and_corrupt_external_keys_fail_closed() -> Result<()> {
    let mut pages = Pages::default();
    let data = PAGE_BYTES - HEADER - (4 + 2 + 1 + Address::ENCODED_BYTES);
    let length = data * 2;
    let first = Pages::address(1);
    let mut leaf = Vec::new();
    key(&mut leaf, b"a");
    leaf.push(1);
    leaf.extend_from_slice(&(length as u32).to_le_bytes());
    leaf.extend_from_slice(&first.encode());
    let root = pages.append_page(&page(1, 0, 1, &leaf))?;
    let mut overflow = Vec::new();
    overflow.extend_from_slice(&(length as u32).to_le_bytes());
    overflow.extend_from_slice(&(data as u16).to_le_bytes());
    overflow.push(1);
    overflow.extend_from_slice(&first.encode());
    overflow.extend_from_slice(&vec![0; data]);
    pages.append_page(&page(4, 0, 0, &overflow))?;
    pages.max_reads.set(25);
    assert!(matches!(
        Tree::new(Some(root)).get(&pages, b"a"),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pages.reads.get(), 2);
    let mut pages = Pages::default();
    let large = vec![7; MAX_KEY_BYTES];
    let tree = Tree::empty().insert(&mut pages, &large, b"value")?;
    pages.reads.set(0);
    let mut visited = Vec::new();
    tree.visit_pages(&pages, |address| {
        visited.push(address);
        Ok(())
    })?;
    assert_eq!(visited.len(), pages.pages.len());
    assert_eq!(pages.reads.get(), pages.pages.len());
    pages.pages[0][HEADER + 32] ^= 1;
    // A valid page checksum must not hide corruption of the external key's digest.
    checksum(&mut pages.pages[0]);
    assert!(matches!(
        tree.get(&pages, &large),
        Err(Error::Corruption(_))
    ));
    let mut visited = Vec::new();
    assert!(matches!(
        tree.visit_pages(&pages, |address| {
            visited.push(address);
            Ok(())
        }),
        Err(Error::Corruption(_))
    ));
    assert_eq!(visited, [tree.root().unwrap()]);
    Ok(())
}

#[test]
fn checksum_preserving_malformed_fields_never_panic_or_exceed_read_budget() -> Result<()> {
    let mut pages = Pages::default();
    let tree = Tree::empty().insert(&mut pages, b"key", b"value")?;
    let root = tree.root().unwrap();
    let index = Pages::index(root)?;
    let original = pages.pages[index];
    let mut seed = 13u64;
    for _ in 0..600 {
        pages.pages[index] = original;
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let offset = 10 + (seed as usize % (PAGE_BYTES - 10));
        pages.pages[index][offset] = (seed >> 32) as u8;
        checksum(&mut pages.pages[index]);
        pages.reads.set(0);
        pages.max_reads.set(MAX_DEPTH + 20);
        let _ = tree.get(&pages, b"key");
        assert!(pages.reads.get() <= MAX_DEPTH + 20);
    }
    Ok(())
}
