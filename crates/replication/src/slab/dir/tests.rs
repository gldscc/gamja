use super::*;
use crate::ErasureProfile;
use std::cell::Cell;

thread_local! {
    static LIST_CANDIDATES: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn record_candidate() {
    LIST_CANDIDATES.set(LIST_CANDIDATES.get() + 1);
}

fn stripe(id: SlabId) -> StripeRecord {
    StripeRecord {
        header: StripeHeader {
            version: StripeHeader::VERSION,
            slab_id: id,
            stripe_index: 0,
            logical_offset: 0,
            payload_bytes: 8192,
            padded_stripe_bytes: 8192,
            shard_bytes: 4096,
            profile: ErasureProfile::RS_2_1,
        },
        location: Arc::new(SlabLoc {
            slab_id: id,
            primary_node: "primary".into(),
            primary_replica: [1; 16],
            shards: Vec::new(),
        }),
        shard_disk_offsets: Vec::new(),
        shard_digests: Vec::new(),
    }
}

#[test]
fn slab_listing_tracks_active_ids_in_cursor_order() {
    let dir = StripeDir::new();
    let max = SlabId(u64::MAX);
    assert!(dir.list_slab_ids(None, 4).is_empty());
    for id in [max, SlabId(17), SlabId(2), SlabId(1)] {
        dir.insert(stripe(id));
    }
    let mut second_stripe = stripe(SlabId(1));
    second_stripe.header.stripe_index = 1;
    second_stripe.header.logical_offset = second_stripe.header.padded_stripe_bytes;
    dir.insert(second_stripe);

    assert!(dir.list_slab_ids(None, 0).is_empty());
    let first = dir.list_slab_ids(None, 2);
    assert_eq!(first, [SlabId(1), SlabId(2)]);
    let cursor = first.last().copied();
    assert!(dir.remove_slab(SlabId(2)).is_some());
    assert!(dir.remove_slab(SlabId(17)).is_some());
    dir.insert(stripe(SlabId(9)));

    let replacement = Arc::new(stripe(SlabId(9)));
    assert!(dir.replace_slab_records(
        SlabId(9),
        Arc::clone(&replacement.location),
        vec![replacement],
    ));
    assert_eq!(dir.list_slab_ids(cursor, 3), [SlabId(9), max]);
    assert_eq!(
        dir.list_slab_ids(None, usize::MAX),
        [SlabId(1), SlabId(9), max]
    );
    assert!(dir.list_slab_ids(Some(max), 1).is_empty());
}

fn scan_candidate_count(slab_count: u64) -> usize {
    const PAGE_SIZE: usize = 32;
    let dir = StripeDir::new();
    let expected: Vec<_> = (1..=slab_count).map(|id| SlabId(id * 3)).collect();
    for &id in expected.iter().rev() {
        dir.insert(stripe(id));
    }

    let mut after = None;
    let mut total = 0;
    for expected_page in expected.chunks(PAGE_SIZE).chain(std::iter::once(&[][..])) {
        LIST_CANDIDATES.set(0);
        let page = dir.list_slab_ids(after, PAGE_SIZE);
        assert_eq!(page, expected_page);
        let candidates = LIST_CANDIDATES.get();
        assert!(
            (page.len()..=DIR_SHARDS * PAGE_SIZE).contains(&candidates),
            "visited {candidates} slab IDs for a page of {}",
            page.len(),
        );
        total += candidates;
        after = page.last().copied();
    }
    total
}

#[test]
fn slab_listing_candidate_work_scales_with_number_of_pages() {
    let small = scan_candidate_count(1024);
    let large = scan_candidate_count(4096);
    assert!(
        large <= 5 * small,
        "4x more slabs visited {small} vs {large} candidates"
    );
}

#[test]
fn stripe_pages_seek_by_offset_and_detect_exact_end_across_shards() {
    let dir = StripeDir::new();
    let active = SlabId(2);
    let last = SlabId(u64::MAX);
    for (id, offset) in [
        (last, 0),
        (SlabId(17), 0),
        (active, 0),
        (SlabId(1), 8192),
        (SlabId(1), 0),
    ] {
        let mut record = stripe(id);
        record.header.logical_offset = offset;
        dir.insert(record);
    }

    let (page, has_more) = dir.page_stripes(None, active, 2);
    let keys: Vec<_> = page.iter().map(|record| record.cursor()).collect();
    assert_eq!(keys, [(SlabId(1), 0), (SlabId(1), 8192)]);
    assert!(has_more);

    // Offset order resumes within a slab even when the cursor is not a live record.
    let (page, has_more) = dir.page_stripes(Some((SlabId(1), 1)), active, 1);
    assert_eq!(page[0].cursor(), (SlabId(1), 8192));
    assert!(has_more);

    assert!(dir.remove_slab(SlabId(1)).is_some());
    let (page, has_more) = dir.page_stripes(keys.last().copied(), active, 2);
    let keys: Vec<_> = page.iter().map(|record| record.cursor()).collect();
    assert_eq!(keys, [(SlabId(17), 0), (last, 0)]);
    assert!(!has_more);
    assert_eq!(
        dir.page_stripes(keys.last().copied(), active, 2),
        (Vec::new(), false)
    );
}
