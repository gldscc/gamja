//! Shared stripe partitioning, bounded [`model::exec::global_fanout_pool`] dispatch,
//! and GF(2^8) accumulation helpers for Reed-Solomon and LRC codecs.

#![forbid(unsafe_code)]

use std::ops::Range;

use model::{Result, STRIPE_CHUNK_BYTES, exec::global_fanout_pool};

use crate::simd;

pub(crate) const PARALLEL_STRIPE_MIN_BYTES: usize = 256 * 1024;
pub(crate) const MAX_STRIPE_WORKERS: usize = 4;

pub(crate) fn stripe_worker_ranges(shard_len: usize) -> Vec<Range<usize>> {
    if shard_len < PARALLEL_STRIPE_MIN_BYTES {
        return Vec::new();
    }
    let num_chunks = shard_len.div_ceil(STRIPE_CHUNK_BYTES);
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_STRIPE_WORKERS)
        .min(num_chunks);
    if workers <= 1 {
        return Vec::new();
    }
    let chunks_per_worker = num_chunks / workers;
    let extra = num_chunks % workers;
    let mut ranges = Vec::with_capacity(workers);
    let mut offset = 0usize;
    for w in 0..workers {
        let count = chunks_per_worker + usize::from(w < extra);
        let end = (offset + count * STRIPE_CHUNK_BYTES).min(shard_len);
        ranges.push(offset..end);
        offset = end;
    }
    ranges
}

/// Runs a stripe encode/repair pass across `ranges`, executing `ranges[0]` inline on the
/// caller's slices without copying and fanning `ranges[1..]` across [`global_fanout_pool`].
pub(crate) fn run_stripe_encode<D, P, FL, FR>(
    inputs: &[D],
    outputs: &mut [P],
    ranges: &[Range<usize>],
    run_local: FL,
    run_remote: FR,
) -> Result<()>
where
    D: AsRef<[u8]>,
    P: AsMut<[u8]>,
    FL: FnOnce(Range<usize>, &[D], &mut [P]),
    FR: Fn(Vec<Vec<u8>>, usize) -> Vec<Vec<u8>> + Send + Sync + 'static,
{
    let Some((first_range, rest_ranges)) = ranges.split_first() else {
        return Ok(());
    };
    if rest_ranges.is_empty() {
        run_local(first_range.clone(), inputs, outputs);
        return Ok(());
    }

    let tasks: Vec<(Vec<Vec<u8>>, usize)> = rest_ranges
        .iter()
        .map(|range| {
            let chunk_inputs = inputs
                .iter()
                .map(|src| src.as_ref()[range.clone()].to_vec())
                .collect();
            (chunk_inputs, range.len())
        })
        .collect();

    let pool = global_fanout_pool();
    let ((), remote_res) = pool.join(
        || run_local(first_range.clone(), inputs, outputs),
        move || {
            pool.map(tasks, move |(chunk_inputs, len)| {
                run_remote(chunk_inputs, len)
            })
        },
    )?;
    let remote_outputs = remote_res?;

    for (range, part_outputs) in rest_ranges.iter().zip(remote_outputs.iter()) {
        for (dst, src) in outputs.iter_mut().zip(part_outputs.iter()) {
            dst.as_mut()[range.clone()].copy_from_slice(src);
        }
    }
    Ok(())
}

pub(crate) struct StripeReconstructSpec<'a> {
    pub(crate) read_indices: &'a [usize],
    pub(crate) write_indices: &'a [usize],
    pub(crate) ranges: &'a [Range<usize>],
}

/// Runs an in-place stripe reconstruction across `spec.ranges`, executing `ranges[0]` inline
/// on the caller's shard buffers without copying and fanning `ranges[1..]` across
/// [`global_fanout_pool`], copying only `read_indices` in and `write_indices` back out.
pub(crate) fn run_stripe_reconstruct<S, FL, FR>(
    shards: &mut [S],
    spec: StripeReconstructSpec<'_>,
    run_local: FL,
    run_remote: FR,
) -> Result<()>
where
    S: AsMut<[u8]>,
    FL: FnOnce(Range<usize>, &mut [S]),
    FR: Fn(&mut [Vec<u8>], usize) + Send + Sync + 'static,
{
    let Some((first_range, rest_ranges)) = spec.ranges.split_first() else {
        return Ok(());
    };
    if rest_ranges.is_empty() {
        run_local(first_range.clone(), shards);
        return Ok(());
    }

    let total_shards = shards.len();
    let tasks: Vec<(Vec<Vec<u8>>, usize)> = rest_ranges
        .iter()
        .map(|range| {
            let len = range.len();
            let mut part_shards = vec![Vec::new(); total_shards];
            for &idx in spec.read_indices {
                part_shards[idx] = shards[idx].as_mut()[range.clone()].to_vec();
            }
            for &idx in spec.write_indices {
                if part_shards[idx].is_empty() {
                    part_shards[idx] = vec![0u8; len];
                }
            }
            (part_shards, len)
        })
        .collect();

    let write_out = spec.write_indices.to_vec();
    let pool = global_fanout_pool();
    let ((), remote_res) = pool.join(
        || run_local(first_range.clone(), shards),
        move || {
            pool.map(tasks, move |(mut part_shards, len)| {
                run_remote(&mut part_shards, len);
                write_out
                    .iter()
                    .map(|&idx| std::mem::take(&mut part_shards[idx]))
                    .collect::<Vec<Vec<u8>>>()
            })
        },
    )?;
    let remote_written = remote_res?;

    for (range, written_parts) in rest_ranges.iter().zip(remote_written.iter()) {
        for (&dst_idx, src) in spec.write_indices.iter().zip(written_parts.iter()) {
            shards[dst_idx].as_mut()[range.clone()].copy_from_slice(src);
        }
    }
    Ok(())
}

pub(crate) fn gf_mul_acc_slices<D: AsRef<[u8]>>(
    dst: &mut [u8],
    sources: &[D],
    row: &[u8],
    range: Range<usize>,
) {
    simd::gf_mul_slice(dst, &sources[0].as_ref()[range.clone()], row[0]);
    for (j, src) in sources.iter().enumerate().skip(1) {
        simd::gf_mul_add(dst, &src.as_ref()[range.clone()], row[j]);
    }
}

pub(crate) fn gf_mul_acc_indexed<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    source_indices: &[usize],
    coeffs: &[u8],
    offset: usize,
    end: usize,
) {
    let mut initialized = false;
    for (&src_idx, &coeff) in source_indices.iter().zip(coeffs.iter()) {
        if coeff == 0 {
            continue;
        }
        let (dst, src) = borrow_dst_src(shards, dst_idx, src_idx);
        if !initialized {
            simd::gf_mul_slice(&mut dst[offset..end], &src[offset..end], coeff);
            initialized = true;
        } else {
            simd::gf_mul_add(&mut dst[offset..end], &src[offset..end], coeff);
        }
    }
    if !initialized {
        shards[dst_idx].as_mut()[offset..end].fill(0);
    }
}

pub(crate) fn gf_mul_acc_parity<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    row: &[u8],
    offset: usize,
    end: usize,
) {
    let (dst, src) = borrow_dst_src(shards, dst_idx, 0);
    simd::gf_mul_slice(&mut dst[offset..end], &src[offset..end], row[0]);
    for (j, &coeff) in row.iter().enumerate().skip(1) {
        let (dst, src) = borrow_dst_src(shards, dst_idx, j);
        simd::gf_mul_add(&mut dst[offset..end], &src[offset..end], coeff);
    }
}

pub(crate) fn borrow_dst_src<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    src_idx: usize,
) -> (&mut [u8], &[u8]) {
    debug_assert_ne!(dst_idx, src_idx);
    if dst_idx < src_idx {
        let (left, right) = shards.split_at_mut(src_idx);
        (left[dst_idx].as_mut(), right[0].as_mut())
    } else {
        let (left, right) = shards.split_at_mut(dst_idx);
        (right[0].as_mut(), left[src_idx].as_mut())
    }
}
