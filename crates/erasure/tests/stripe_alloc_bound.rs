//! Deterministic allocation-bound coverage for parallel RS and LRC stripe fanout.
//!
//! Uses a dedicated counting `#[global_allocator]` to prove that per-call heap
//! allocations during large-stripe parallel encode, local XOR, and full
//! reconstruction stay strictly bounded by `O(worker_count * shard_count *
//! STRIPE_CHUNK_BYTES)` and remain independent of full stripe length.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use erasure::{LocalReconstructionCode, ReedSolomon, Result};
use model::STRIPE_CHUNK_BYTES;

const MAX_REMOTE_WORKERS: usize = 3;
/// Fixed overhead allowance for Vec headers and `FanoutPool` per-window task dispatch.
const DISPATCH_OVERHEAD_BUDGET: usize = 256 * 1024;

struct CountingAlloc;

static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegates directly to the standard System allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let size = layout.size();
            ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            PEAK_LIVE_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: Delegates directly to the standard System allocator.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Delegates directly to the standard System allocator.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let old_size = layout.size();
            if new_size >= old_size {
                let delta = new_size - old_size;
                ALLOC_BYTES.fetch_add(delta, Ordering::Relaxed);
                let live = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed) + delta;
                PEAK_LIVE_BYTES.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE_BYTES.fetch_sub(old_size - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

#[derive(Debug, Clone, Copy)]
struct AllocStats {
    allocated_bytes: usize,
    peak_delta_bytes: usize,
}

fn measure_alloc<T>(f: impl FnOnce() -> T) -> (T, AllocStats) {
    let start_alloc = ALLOC_BYTES.load(Ordering::SeqCst);
    let start_live = LIVE_BYTES.load(Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(start_live, Ordering::SeqCst);
    let out = f();
    let end_alloc = ALLOC_BYTES.load(Ordering::SeqCst);
    let peak_live = PEAK_LIVE_BYTES.load(Ordering::SeqCst);
    (
        out,
        AllocStats {
            allocated_bytes: end_alloc.saturating_sub(start_alloc),
            peak_delta_bytes: peak_live.saturating_sub(start_live),
        },
    )
}

fn test_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let bytes = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

fn bounded_scratch_budget(active_shards: usize) -> usize {
    MAX_REMOTE_WORKERS * active_shards * STRIPE_CHUNK_BYTES + DISPATCH_OVERHEAD_BUDGET
}

fn warm_up_fanout_pool() -> Result<()> {
    let rs = ReedSolomon::new(2, 1)?;
    let data = vec![vec![0x11u8; 256 * 1024]; 2];
    let mut parity = vec![vec![0u8; 256 * 1024]; 1];
    rs.encode(&data, &mut parity)
}

fn measure_rs_pair(shard_len: usize) -> Result<(AllocStats, AllocStats)> {
    let rs = ReedSolomon::new(6, 3)?;
    let data: Vec<Vec<u8>> = (0..rs.data_shards())
        .map(|i| test_bytes(0x5253_A000 + i as u64, shard_len))
        .collect();
    let mut parity = vec![vec![0u8; shard_len]; rs.parity_shards()];

    let (enc_res, enc_stats) = measure_alloc(|| rs.encode(&data, &mut parity));
    enc_res?;

    let mut present = vec![true; rs.total_shards()];
    present[0] = false;
    present[3] = false;
    present[6] = false;
    let plan = rs.plan_reconstruct(&present)?;

    let mut shards = data.clone();
    shards.extend(parity.clone());
    shards[0].fill(0x5A);
    shards[3].fill(0x5A);
    shards[6].fill(0x5A);

    let (rec_res, rec_stats) = measure_alloc(|| rs.reconstruct_with_plan(&plan, &mut shards));
    rec_res?;

    assert_eq!(shards[0], data[0]);
    assert_eq!(shards[3], data[3]);
    assert_eq!(shards[6], parity[0]);

    Ok((enc_stats, rec_stats))
}

fn measure_lrc_triple(shard_len: usize) -> Result<(AllocStats, AllocStats, AllocStats)> {
    let lrc = LocalReconstructionCode::new(6, 2, 2)?;
    let data: Vec<Vec<u8>> = (0..lrc.data_shards())
        .map(|i| test_bytes(0x4C52_A000 + i as u64, shard_len))
        .collect();
    let mut parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];

    let (enc_res, enc_stats) = measure_alloc(|| lrc.encode(&data, &mut parity));
    enc_res?;

    let mut all_shards = data;
    all_shards.extend(parity);

    let peer_indices = lrc.local_repair_inputs(2)?;
    let peers: Vec<&[u8]> = peer_indices
        .iter()
        .map(|&idx| all_shards[idx].as_slice())
        .collect();
    let mut local_dst = vec![0u8; shard_len];
    let (local_res, local_stats) =
        measure_alloc(|| lrc.reconstruct_local(2, &peers, &mut local_dst));
    local_res?;
    assert_eq!(local_dst, all_shards[2]);

    let mut present = vec![true; lrc.total_shards()];
    present[0] = false;
    present[3] = false;
    present[6] = false;
    present[8] = false;
    let plan = lrc.plan_reconstruct(&present)?;

    let mut shards = all_shards.clone();
    for &idx in &[0usize, 3, 6, 8] {
        shards[idx].fill(0x3C);
    }
    let (rec_res, rec_stats) = measure_alloc(|| lrc.reconstruct_with_plan(&plan, &mut shards));
    rec_res?;
    assert_eq!(shards, all_shards);

    Ok((enc_stats, local_stats, rec_stats))
}

#[test]
fn large_stripe_fanout_allocations_are_bounded_and_length_independent() -> Result<()> {
    // Warm up the global fanout pool once before taking allocation measurements.
    warm_up_fanout_pool()?;

    let small_len = 1024 * 1024 + 137;
    let large_len = 4 * 1024 * 1024 + 137;

    let (rs_enc_1m, rs_rec_1m) = measure_rs_pair(small_len)?;
    let (rs_enc_4m, rs_rec_4m) = measure_rs_pair(large_len)?;

    let rs_budget = bounded_scratch_budget(9);
    assert!(
        rs_enc_4m.allocated_bytes <= rs_budget && rs_enc_4m.peak_delta_bytes <= rs_budget,
        "RS(6,3) 4 MiB encode exceeded bounded scratch budget ({rs_budget} B): {rs_enc_4m:?}"
    );
    assert!(
        rs_rec_4m.allocated_bytes <= rs_budget && rs_rec_4m.peak_delta_bytes <= rs_budget,
        "RS(6,3) 4 MiB reconstruct exceeded bounded scratch budget ({rs_budget} B): {rs_rec_4m:?}"
    );
    assert!(
        rs_enc_4m.peak_delta_bytes <= rs_enc_1m.peak_delta_bytes + 64 * 1024,
        "RS encode peak scratch grew with stripe length: 1 MiB={rs_enc_1m:?}, 4 MiB={rs_enc_4m:?}"
    );
    assert!(
        rs_rec_4m.peak_delta_bytes <= rs_rec_1m.peak_delta_bytes + 64 * 1024,
        "RS reconstruct peak scratch grew with stripe length: 1 MiB={rs_rec_1m:?}, 4 MiB={rs_rec_4m:?}"
    );

    let (lrc_enc_1m, lrc_local_1m, lrc_rec_1m) = measure_lrc_triple(small_len)?;
    let (lrc_enc_4m, lrc_local_4m, lrc_rec_4m) = measure_lrc_triple(large_len)?;

    let lrc_budget = bounded_scratch_budget(10);
    let lrc_local_budget = bounded_scratch_budget(4);
    assert!(
        lrc_enc_4m.allocated_bytes <= lrc_budget && lrc_enc_4m.peak_delta_bytes <= lrc_budget,
        "LRC(6,2,2) 4 MiB encode exceeded bounded scratch budget ({lrc_budget} B): {lrc_enc_4m:?}"
    );
    assert!(
        lrc_local_4m.allocated_bytes <= lrc_local_budget
            && lrc_local_4m.peak_delta_bytes <= lrc_local_budget,
        "LRC(6,2,2) 4 MiB local XOR exceeded bounded scratch budget ({lrc_local_budget} B): {lrc_local_4m:?}"
    );
    assert!(
        lrc_rec_4m.allocated_bytes <= lrc_budget && lrc_rec_4m.peak_delta_bytes <= lrc_budget,
        "LRC(6,2,2) 4 MiB reconstruct exceeded bounded scratch budget ({lrc_budget} B): {lrc_rec_4m:?}"
    );
    assert!(
        lrc_enc_4m.peak_delta_bytes <= lrc_enc_1m.peak_delta_bytes + 64 * 1024,
        "LRC encode peak scratch grew with stripe length: 1 MiB={lrc_enc_1m:?}, 4 MiB={lrc_enc_4m:?}"
    );
    assert!(
        lrc_local_4m.peak_delta_bytes <= lrc_local_1m.peak_delta_bytes + 64 * 1024,
        "LRC local XOR peak scratch grew with stripe length: 1 MiB={lrc_local_1m:?}, 4 MiB={lrc_local_4m:?}"
    );
    assert!(
        lrc_rec_4m.peak_delta_bytes <= lrc_rec_1m.peak_delta_bytes + 64 * 1024,
        "LRC reconstruct peak scratch grew with stripe length: 1 MiB={lrc_rec_1m:?}, 4 MiB={lrc_rec_4m:?}"
    );
    Ok(())
}
