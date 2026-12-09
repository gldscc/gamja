//! Process-heap allocation regression for `SlotWindow` post-commit mutations.
//!
//! Uses a dedicated thread-local counting `#[global_allocator]` so that every
//! `SlotWindow::insert` and `SlotWindow::retire` on a brand-new writer thread
//! (including replacement and concurrent reader contention) is proven to perform
//! zero heap allocations.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../src/approval/slot_window/window.rs"]
mod slot_window;

use model::Result;
use slot_window::{SlotEntry, SlotWindow};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use volume::{
    Limits, Store,
    device::Group,
    journal::{
        SLOTS, Shard,
        approval::{Access, ApprovalJournal, BatchOutcomes, BatchRecord, Decision, Executor, Work},
    },
};

struct CountingAlloc;

thread_local! {
    static ACTIVE_COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

fn record_alloc() {
    let _ = ACTIVE_COUNT.try_with(|cell| {
        if let Some(count) = cell.get() {
            cell.set(Some(count.saturating_add(1)));
        }
    });
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All allocations are forwarded to System with the same layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forward System allocation and caller layouts unchanged.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn count_thread_allocations<T>(run: impl FnOnce() -> T) -> (T, usize) {
    assert!(ACTIVE_COUNT.get().is_none());
    ACTIVE_COUNT.set(Some(0));
    let out = run();
    let count = ACTIVE_COUNT
        .take()
        .expect("allocation counter active until call returns");
    (out, count)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TestResource {
    Key(u64),
}

enum TestFootprint {
    Single([Access<TestResource>; 1]),
}

impl AsRef<[Access<TestResource>]> for TestFootprint {
    fn as_ref(&self) -> &[Access<TestResource>] {
        match self {
            Self::Single(a) => a,
        }
    }
}

struct TestRow {
    incarnation: [u8; 16],
    sequence: u64,
    tag: u64,
}

impl SlotEntry for TestRow {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    executor: Arc<Executor<TestFootprint, u64, 4>>,
    window: Arc<SlotWindow<TestRow>>,
}

fn open_fixture() -> Result<Fixture> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    let container = store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::create_embedded(container, store.clone(), 0)?,
            Shard::create_embedded(container, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!("fresh journal"),
    )?;
    let executor = Arc::new(Executor::<TestFootprint, u64, 4>::new(journal)?);
    let window = Arc::new(SlotWindow::<TestRow>::new(store, "alloc-window")?);
    Ok(Fixture {
        _dir: dir,
        executor,
        window,
    })
}

fn commit_on_fresh_thread(
    executor: &Arc<Executor<TestFootprint, u64, 4>>,
    window: &Arc<SlotWindow<TestRow>>,
    key_idx: u64,
    tag: u64,
) -> Result<usize> {
    let executor = Arc::clone(executor);
    let window = Arc::clone(window);
    thread::spawn(move || -> Result<usize> {
        let r = executor.register(TestFootprint::Single([Access {
            resource: TestResource::Key(key_idx),
            start: 0,
            end: 1,
            write: true,
        }]))?;
        executor.prepared(r, tag)?;
        let mut insert_allocs = usize::MAX;
        executor
            .dispatch_batch(Duration::ZERO, |work| match work {
                Work::Mutations(items, pub_) => {
                    let (rec, tag) = items.into_iter().next().unwrap();
                    let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                    encoded[Decision::HEADER_BYTES..].copy_from_slice(b"ALC1");
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: tag,
                        encoded: &mut encoded,
                        descriptor: &[],
                        frames: &[],
                    }];
                    let res = pub_
                        .commit_batch(&mut records, |_, payload, record| {
                            // Preallocate the entry Arc before measuring SlotWindow::insert.
                            let row = Arc::new(TestRow {
                                incarnation: payload.incarnation(),
                                sequence: record.sequence(),
                                tag,
                            });
                            let (res, allocs) =
                                count_thread_allocations(|| window.insert(&payload, record, row));
                            insert_allocs = allocs;
                            res
                        })
                        .map(|_| ());
                    BatchOutcomes::single((rec, res))
                }
                Work::Barrier(..) => unreachable!(),
            })?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1?;
        Ok(insert_allocs)
    })
    .join()
    .expect("fresh writer thread panicked")
}

fn retire_on_fresh_thread(
    executor: &Arc<Executor<TestFootprint, u64, 4>>,
    window: &Arc<SlotWindow<TestRow>>,
    max_entries: usize,
) -> Result<(usize, usize)> {
    let executor = Arc::clone(executor);
    let window = Arc::clone(window);
    thread::spawn(move || -> Result<(usize, usize)> {
        let mut retire_allocs = usize::MAX;
        let summary = executor.checkpoint_prepared(
            max_entries,
            |_| Ok(()),
            |_, tx, _, _, _| Ok((tx, true)),
            |cut| {
                let (res, allocs) = count_thread_allocations(|| window.retire(cut));
                retire_allocs = allocs;
                res
            },
        )?;
        Ok((summary.count(), retire_allocs))
    })
    .join()
    .expect("fresh retire thread panicked")
}

#[test]
fn slot_window_fresh_thread_insert_and_retire_zero_heap_allocations() -> Result<()> {
    let Fixture {
        _dir,
        executor,
        window,
    } = open_fixture()?;

    // 1. First-ever insert on a brand-new thread must allocate zero heap memory.
    assert_eq!(commit_on_fresh_thread(&executor, &window, 0, 1)?, 0);
    assert_eq!(window.occupied_count(), 1);

    // 2. Second insert on another brand-new thread (other lane) must allocate zero heap memory.
    assert_eq!(commit_on_fresh_thread(&executor, &window, 1, 2)?, 0);
    assert_eq!(window.occupied_count(), 2);

    // 3. First-ever retire on a brand-new thread must allocate zero heap memory.
    let (retired, retire_allocs) = retire_on_fresh_thread(&executor, &window, 2)?;
    assert_eq!(retired, 2);
    assert_eq!(retire_allocs, 0);
    assert_eq!(window.occupied_count(), 0);

    // 4. Replacement insert (wrapping around to an occupied physical slot) + retire on fresh
    //    threads under active concurrent reader load must allocate zero heap memory.
    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop_reader);
    let reader_window = Arc::clone(&window);
    let reader = thread::spawn(move || -> Result<u64> {
        let mut reads = 0u64;
        while !reader_stop.load(Ordering::Acquire) {
            let _ = reader_window.read_slots(
                || 0u64,
                |slots| Ok(slots.iter().flatten().map(|r| r.tag).sum()),
            )?;
            reads += 1;
        }
        Ok(reads)
    });

    let mut test_res = Ok(());
    for round in 0..(SLOTS / 2 + 2) {
        match commit_on_fresh_thread(&executor, &window, 0, 100 + round) {
            Ok(allocs) => assert_eq!(
                allocs, 0,
                "fresh-thread insert under reader contention allocated {allocs} times"
            ),
            Err(err) => {
                test_res = Err(err);
                break;
            }
        }
        if round % 8 == 7 {
            match retire_on_fresh_thread(&executor, &window, 8) {
                Ok((_, allocs)) => assert_eq!(
                    allocs, 0,
                    "fresh-thread retire under reader contention allocated {allocs} times"
                ),
                Err(err) => {
                    test_res = Err(err);
                    break;
                }
            }
        }
    }

    stop_reader.store(true, Ordering::Release);
    let reads = reader.join().expect("reader thread panicked")?;
    test_res?;
    assert!(reads > 0);

    let (_, final_allocs) = retire_on_fresh_thread(&executor, &window, SLOTS as usize)?;
    assert_eq!(final_allocs, 0);
    assert_eq!(window.occupied_count(), 0);
    Ok(())
}
