//! Conservative requested-heap bound for descriptors retained along a maximum-depth batch path.
use super::super::{
    MAX_DEPTH, MAX_KEY_BYTES, MAX_VALUE_BYTES, WORKING_BYTES, codec,
    node::{Child, Entry, INLINE, LEAF_MAX_ENTRIES},
};
use super::pack::Tail;
use crate::{Address, PAGE_BYTES};
use std::mem::size_of;
const MIN_CHILD: usize = 3 + Address::ENCODED_BYTES;
const MAX_CHILDREN: usize = codec::BODY_BYTES / MIN_CHILD;
// Encoding already charges MIN_CHILD per descriptor; only remaining page bytes can be inline keys.
const DECODED_BRANCH: usize = codec::BODY_BYTES + MAX_CHILDREN * (size_of::<Child>() - MIN_CHILD);
// The checked raw branch page is dropped before descent. Its space pays for one deferred full
// emitter page, so balancing never needs to write/rewrite a speculative parent page.
const PER_HEIGHT: usize = DECODED_BRANCH
    + 2 * codec::BODY_BYTES
    + 6 * INLINE
    + size_of::<Option<Tail>>()
    + 4 * (size_of::<Child>() + INLINE);
// Old/merged/packed leaf descriptor vectors, rounded for their bounded geometric capacity growth.
const LEAF: usize =
    3 * LEAF_MAX_ENTRIES.next_power_of_two() * size_of::<Entry>() + 3 * codec::BODY_BYTES;
const FIXED: usize = MAX_DEPTH * PER_HEIGHT
    + LEAF
    + MAX_VALUE_BYTES
    + 2 * MAX_KEY_BYTES
    // reserve_exact may temporarily retain old4K + new8K + current4K, then encode one4K page.
    // Count that full transient footprint plus I/O margin, rather than assuming in-place realloc.
    + 6 * PAGE_BYTES
    + MAX_DEPTH * size_of::<Address>()
    + 16 * 1024;
const _: () = assert!(FIXED <= WORKING_BYTES);
// Split/merge outputs attributable to the bounded delta are charged separately at1KiB/mutation.
