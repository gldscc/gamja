//! Allocation regression coverage for the in-memory tag-set update plan.
//!
//! Count allocations only on the calling thread, outside fixture construction
//! and assertions. The allocator is isolated to this test binary; production
//! vector code remains safe Rust.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};
use vector::{Error, PayloadIndex, PayloadIndexLimits, PayloadPredicate, PayloadValue};

const TAG_BYTES: usize = 4096;
const DOC_TAGS: usize = 128;
const DICTIONARY_TERMS: usize = 192;

#[derive(Clone, Copy, Debug, Default)]
struct AllocStats {
    bytes: usize,
    tag_allocations: usize,
}

thread_local! {
    static TRACKING: Cell<Option<AllocStats>> = const { Cell::new(None) };
}

fn record_allocation(bytes: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if let Some(mut stats) = tracking.get() {
            stats.bytes += bytes;
            stats.tag_allocations += usize::from(bytes == TAG_BYTES);
            tracking.set(Some(stats));
        }
    });
}

struct CountingAlloc;

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates the unchanged layout to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_allocation(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The pointer and layout came from the system allocator.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Delegates the unchanged pointer, layout and size.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            record_allocation(new_size);
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn measure<T>(f: impl FnOnce() -> T) -> (T, AllocStats) {
    TRACKING.with(|tracking| tracking.set(Some(AllocStats::default())));
    let result = f();
    let stats = TRACKING.with(|tracking| tracking.take().unwrap_or_default());
    (result, stats)
}

fn tag(i: usize) -> String {
    let mut tag = format!("{i:04}");
    tag.push_str(&"x".repeat(TAG_BYTES - tag.len()));
    tag
}

fn attrs(range: std::ops::Range<usize>) -> [(&'static str, PayloadValue); 1] {
    [("tags", PayloadValue::TagSet(range.rev().map(tag).collect()))]
}

fn assert_update_budget(stats: AllocStats, tag_count: usize) {
    // Exactly one owned string per input tag, for the canonical doc values.
    // All dictionary keys already exist on successful updates. Rejections must
    // not allocate extra strings to check either old or new terms.
    assert_eq!(stats.tag_allocations, tag_count, "{stats:?}");
    // Two metadata vectors for validation, one compact position diff per field,
    // and bounded posting Vec growth; no scratch hash sets or copies of tag bytes.
    let budget = tag_count * TAG_BYTES + 10 * 1024;
    assert!(stats.bytes <= budget, "{stats:?} exceeds {budget} bytes");
}

fn postings(index: &PayloadIndex, i: usize) -> vector::Result<Vec<u32>> {
    index
        .evaluate(&PayloadPredicate::TagContainsAll {
            attribute: "tags".into(),
            tags: vec![tag(i)],
        })
        .map(|set| set.to_sorted_vec())
}

#[test]
fn tagset_preflight_and_apply_do_not_copy_existing_dictionary_keys() {
    let mut index = PayloadIndex::with_limits(PayloadIndexLimits {
        max_docs: 2,
        max_fields: 1,
        max_terms_per_field: DICTIONARY_TERMS,
        max_tags_per_doc: DICTIONARY_TERMS,
        max_value_bytes: TAG_BYTES,
        max_total_postings: DOC_TAGS + DICTIONARY_TERMS,
    })
    .unwrap();
    // Doc 1 owns every dictionary key. Doc 0 initially shares the first 128.
    index.upsert_doc(1, &attrs(0..DICTIONARY_TERMS)).unwrap();
    let first = attrs(0..DOC_TAGS);
    let shifted = attrs(DICTIONARY_TERMS - DOC_TAGS..DICTIONARY_TERMS);
    index.upsert_doc(0, &first).unwrap();

    for candidate in [&shifted, &shifted, &first, &shifted] {
        let (result, stats) = measure(|| index.upsert_doc(0, candidate));
        result.unwrap();
        assert_update_budget(stats, DOC_TAGS);
        assert_eq!(index.total_postings(), DOC_TAGS + DICTIONARY_TERMS);
    }
    let repeated_tag = [(
        "tags",
        PayloadValue::TagSet(
            (DICTIONARY_TERMS - DOC_TAGS..DICTIONARY_TERMS)
                .rev()
                .chain(std::iter::once(DICTIONARY_TERMS - 1))
                .map(tag)
                .collect(),
        ),
    )];
    let (result, stats) = measure(|| index.upsert_doc(0, &repeated_tag));
    result.unwrap();
    assert_update_budget(stats, DOC_TAGS);
    assert_eq!(index.total_postings(), DOC_TAGS + DICTIONARY_TERMS);

    // All retired candidates still have doc 1's posting, so adding a new term
    // must fail; the total number of attempted postings is unchanged.
    let novel_term = [(
        "tags",
        PayloadValue::TagSet(
            (0..DOC_TAGS - 1)
                .chain(std::iter::once(DICTIONARY_TERMS))
                .map(tag)
                .collect(),
        ),
    )];
    let (result, stats) = measure(|| index.upsert_doc(0, &novel_term));
    assert!(matches!(result, Err(Error::ResourceExhausted(_))));
    assert_update_budget(stats, DOC_TAGS);

    // All candidates are existing terms but the posting count would exceed the
    // limit by one, after successful term accounting.
    let too_many_postings = attrs(0..DOC_TAGS + 1);
    let (result, stats) = measure(|| index.upsert_doc(0, &too_many_postings));
    assert!(matches!(result, Err(Error::ResourceExhausted(_))));
    assert_update_budget(stats, DOC_TAGS + 1);

    assert_eq!(index.total_docs(), 2);
    assert_eq!(index.total_postings(), DOC_TAGS + DICTIONARY_TERMS);
    for i in 0..DICTIONARY_TERMS {
        let expected = if i < DICTIONARY_TERMS - DOC_TAGS {
            vec![1]
        } else {
            vec![0, 1]
        };
        assert_eq!(postings(&index, i).unwrap(), expected, "term {i}");
    }
    assert!(postings(&index, DICTIONARY_TERMS).unwrap().is_empty());

    // The failed operations did not poison the next valid edit, either.
    index.upsert_doc(0, &first).unwrap();
    assert_eq!(postings(&index, 0).unwrap(), vec![0, 1]);
    assert_eq!(postings(&index, DICTIONARY_TERMS - 1).unwrap(), vec![1]);
    assert_eq!(index.total_postings(), DOC_TAGS + DICTIONARY_TERMS);

    // Once the other owner is gone, the same shift really introduces 64 new
    // dictionary keys. Only those (plus the canonical doc strings) get copied.
    assert!(index.remove_doc(1));
    let (result, stats) = measure(|| index.upsert_doc(0, &shifted));
    result.unwrap();
    assert_eq!(stats.tag_allocations, DICTIONARY_TERMS, "{stats:?}");
    assert_eq!(index.total_docs(), 1);
    assert_eq!(index.total_postings(), DOC_TAGS);
    assert!(postings(&index, 0).unwrap().is_empty());
    assert_eq!(postings(&index, DICTIONARY_TERMS - 1).unwrap(), vec![0]);
}
