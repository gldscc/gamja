//! Process-heap accounting is enabled only on the thread measuring the read gate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
// Reuse the integration fixture without installing a counting allocator in the
// existing timing-sensitive integration test binary.
#[allow(dead_code)]
#[path = "integration/common.rs"]
mod common;

use common::{build_three_node_cluster, start_three_nodes};
use gamja_controller::consensus::ReadConsistency;
use model::Result;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    time::{Duration, Instant},
};

struct CountingAlloc;

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
}

fn count_allocation() {
    let _ = ALLOCATIONS.try_with(|count| {
        if let Some(n) = count.get() {
            count.set(Some(n.saturating_add(1)));
        }
    });
}

// As in the repository's slot-window allocation regression, forward all
// layouts to System unchanged and count successful allocations on one thread.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid allocation layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            count_allocation();
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid allocation layout.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            count_allocation();
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: Forward the caller's pointer and layouts unchanged.
        let ptr = unsafe { System.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            count_allocation();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forward the caller's pointer and layout unchanged.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

#[test]
fn leader_and_follower_lease_read_gate_performs_zero_heap_allocations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (configs, listeners, _) = build_three_node_cluster(dir.path(), "lease-alloc")?;
    let (nodes, leader, _, _) = start_three_nodes(&configs, listeners)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    for (i, node) in nodes.iter().enumerate() {
        let engine = node.as_ref().unwrap().consensus();
        while !engine.has_active_quorum() {
            assert!(Instant::now() < deadline, "node {i} never acquired quorum");
            std::thread::yield_now();
        }
        assert_eq!(engine.is_leader(), i == leader);

        // Measure the gate, including its returned leader identity (not serialization).
        ALLOCATIONS.set(Some(0));
        for _ in 0..100 {
            std::hint::black_box(engine.require_read(ReadConsistency::Lease).unwrap());
        }
        let count = ALLOCATIONS.take().unwrap();
        assert_eq!(count, 0, "lease read allocated on controller {i}");
    }
    Ok(())
}
