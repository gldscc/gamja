//! Leaf key-tag hashing and SIMD tag scanning.
//!
//! This is the only module in `tree` that permits `unsafe` code (strictly for SIMD vector loads).
#![deny(unsafe_op_in_unsafe_fn)]

use std::ops::ControlFlow;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Compute the 1-byte leaf tag for an inline key (`key.len() <= INLINE`).
/// Uses 64-bit FNV-1a followed by a SplitMix64 finalizer so trailing byte
/// differences (e.g. big-endian sector/inode numbers) avalanche cleanly.
#[inline]
pub(super) fn inline_key_tag(key: &[u8]) -> u8 {
    let mut h = FNV_OFFSET_BASIS;
    for &byte in key {
        h ^= u64::from(byte);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h >> 56) as u8
}

/// Compute the 1-byte leaf tag for a lookup key.
/// Inline keys (`<= INLINE`) use `inline_key_tag`; external keys (`> INLINE`) use
/// `blake3(key)[0]`, matching `Key::External.digest[0]` without overflow reads on encode/split.
#[inline]
pub(super) fn target_key_tag(key: &[u8]) -> u8 {
    if key.len() <= super::node::INLINE {
        inline_key_tag(key)
    } else {
        blake3::hash(key).as_bytes()[0]
    }
}

/// Scan `tags[..count]` for entries equal to `needle`, invoking `on_hit(index)` in ascending
/// index order. `tags` may include 32-byte zero padding beyond `count`; lanes `>= count` are
/// always masked out (including when `needle == 0`).
#[inline]
#[cfg_attr(
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ),
        target_arch = "x86_64"
    ),
    allow(unsafe_code)
)]
pub(super) fn scan_tags<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    assert!(count <= tags.len(), "tag scan count exceeds slice length");
    if count == 0 {
        return Ok(ControlFlow::Continue(()));
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    {
        // SAFETY: `cfg(target_feature = "neon")` guarantees NEON is enabled on this target.
        unsafe { scan_tags_neon(tags, count, needle, on_hit) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support at runtime.
            return unsafe { scan_tags_avx2(tags, count, needle, on_hit) };
        }
        #[cfg(target_feature = "sse2")]
        {
            // SAFETY: `cfg(target_feature = "sse2")` guarantees SSE2 is enabled on this target.
            return unsafe { scan_tags_sse2(tags, count, needle, on_hit) };
        }
        #[cfg(not(target_feature = "sse2"))]
        {
            return scan_tags_scalar_from(tags, count, 0, needle, on_hit);
        }
    }

    #[cfg(not(any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ),
        target_arch = "x86_64"
    )))]
    {
        scan_tags_scalar_from(tags, count, 0, needle, on_hit)
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[target_feature(enable = "neon")]
#[allow(unsafe_code)]
unsafe fn scan_tags_neon<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::aarch64::{
        vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
        vshrn_n_u16,
    };

    let needle_vec = vdupq_n_u8(needle);
    let mut offset = 0usize;
    while offset < count && offset + 16 <= tags.len() {
        // SAFETY: `offset + 16 <= tags.len()`, so `tags.as_ptr().add(offset)` points to
        // at least 16 readable bytes within `tags`, and `vld1q_u8` permits unaligned byte pointers.
        let chunk = unsafe { vld1q_u8(tags.as_ptr().add(offset)) };
        let cmp = vceqq_u8(chunk, needle_vec);
        // Little-endian 4-instruction movemask: each byte lane k maps to nibble k (bits 4*k..4*k+4).
        let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
        let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow)) & 0x1111_1111_1111_1111;
        let remaining = count - offset;
        if remaining < 16 {
            mask &= (1u64 << (remaining * 4)) - 1;
        }
        while mask != 0 {
            let lane = (mask.trailing_zeros() >> 2) as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 16;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unsafe_code)]
unsafe fn scan_tags_avx2<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };

    let needle_vec = _mm256_set1_epi8(needle as i8);
    let mut offset = 0usize;
    while offset < count && offset + 32 <= tags.len() {
        // SAFETY: `offset + 32 <= tags.len()`, so reading 32 unaligned bytes from
        // `tags.as_ptr().add(offset)` is strictly in bounds; AVX2 was checked by the caller.
        let chunk = unsafe { _mm256_loadu_si256(tags.as_ptr().add(offset).cast::<__m256i>()) };
        let cmp = _mm256_cmpeq_epi8(chunk, needle_vec);
        let mut mask = _mm256_movemask_epi8(cmp) as u32;
        let remaining = count - offset;
        if remaining < 32 {
            mask &= (1u32 << remaining) - 1;
        }
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 32;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sse2")]
#[allow(unsafe_code)]
unsafe fn scan_tags_sse2<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    use std::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    };

    let needle_vec = _mm_set1_epi8(needle as i8);
    let mut offset = 0usize;
    while offset < count && offset + 16 <= tags.len() {
        // SAFETY: `offset + 16 <= tags.len()`, so reading 16 unaligned bytes from
        // `tags.as_ptr().add(offset)` is strictly in bounds.
        let chunk = unsafe { _mm_loadu_si128(tags.as_ptr().add(offset).cast::<__m128i>()) };
        let cmp = _mm_cmpeq_epi8(chunk, needle_vec);
        let mut mask = _mm_movemask_epi8(cmp) as u32;
        let remaining = count - offset;
        if remaining < 16 {
            mask &= (1u32 << remaining) - 1;
        }
        while mask != 0 {
            let lane = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let ControlFlow::Break(found) = on_hit(offset + lane)? {
                return Ok(ControlFlow::Break(found));
            }
        }
        offset += 16;
    }
    scan_tags_scalar_from(tags, count, offset, needle, on_hit)
}

#[inline]
fn scan_tags_scalar_from<T, E>(
    tags: &[u8],
    count: usize,
    start: usize,
    needle: u8,
    mut on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    if start >= count {
        return Ok(ControlFlow::Continue(()));
    }
    for (rel, &tag) in tags[start..count].iter().enumerate() {
        if tag == needle
            && let ControlFlow::Break(found) = on_hit(start + rel)?
        {
            return Ok(ControlFlow::Break(found));
        }
    }
    Ok(ControlFlow::Continue(()))
}

#[cfg(test)]
pub(super) fn scan_tags_scalar<T, E>(
    tags: &[u8],
    count: usize,
    needle: u8,
    on_hit: impl FnMut(usize) -> std::result::Result<ControlFlow<T>, E>,
) -> std::result::Result<ControlFlow<T>, E> {
    assert!(count <= tags.len(), "tag scan count exceeds slice length");
    scan_tags_scalar_from(tags, count, 0, needle, on_hit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::codec::LEAF_MAX_ENTRIES;

    fn collect_simd(tags: &[u8], count: usize, needle: u8) -> Vec<usize> {
        let mut hits = Vec::new();
        let res: std::result::Result<ControlFlow<()>, ()> =
            scan_tags(tags, count, needle, |index| {
                hits.push(index);
                Ok(ControlFlow::Continue(()))
            });
        assert_eq!(res, Ok(ControlFlow::Continue(())));
        hits
    }

    fn collect_scalar(tags: &[u8], count: usize, needle: u8) -> Vec<usize> {
        let mut hits = Vec::new();
        let res: std::result::Result<ControlFlow<()>, ()> =
            scan_tags_scalar(tags, count, needle, |index| {
                hits.push(index);
                Ok(ControlFlow::Continue(()))
            });
        assert_eq!(res, Ok(ControlFlow::Continue(())));
        hits
    }

    #[test]
    fn simd_matches_scalar_across_all_leaf_counts_and_edge_patterns() {
        // Test every count 0..=364 with both 32-byte padded slices (zero tail) and exact-length slices.
        for count in 0..=LEAF_MAX_ENTRIES {
            let padded_len = count.next_multiple_of(32);
            let mut tags = vec![0u8; padded_len];
            // Deterministic pseudo-random fill containing duplicates, zeros, and 0xFF.
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (count as u64);
            for slot in &mut tags[..count] {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *slot = (state >> 56) as u8;
            }
            // Test needle == 0 (must ignore zero padding in [count..padded_len]!),
            // needle == 0xFF, and the first/last entry's tag.
            let mut needles = vec![0u8, 1, 0x55, 0xAA, 0xFF];
            if count > 0 {
                needles.push(tags[0]);
                needles.push(tags[count - 1]);
            }
            for needle in needles {
                assert_eq!(
                    collect_simd(&tags, count, needle),
                    collect_scalar(&tags, count, needle),
                    "padded mismatch for count={count}, needle={needle:#x}"
                );
                assert_eq!(
                    collect_simd(&tags[..count], count, needle),
                    collect_scalar(&tags[..count], count, needle),
                    "exact mismatch for count={count}, needle={needle:#x}"
                );
            }
        }
    }

    #[test]
    fn simd_handles_all_zeros_last_lane_hit_and_all_duplicates() {
        for count in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 363, 364] {
            let padded_len = count.next_multiple_of(32);
            // All-zero entries + zero padding: needle == 0 must hit exactly 0..count.
            let zeros = vec![0u8; padded_len];
            let expected: Vec<usize> = (0..count).collect();
            assert_eq!(collect_simd(&zeros, count, 0), expected);
            assert!(collect_simd(&zeros, count, 1).is_empty());

            if count > 0 {
                // Single hit on the exact last valid lane.
                let mut last_only = vec![0x77u8; padded_len];
                last_only[count..].fill(0);
                last_only[count - 1] = 0;
                assert_eq!(collect_simd(&last_only, count, 0), vec![count - 1]);

                last_only[count - 1] = 0x42;
                assert_eq!(collect_simd(&last_only, count, 0x42), vec![count - 1]);
                assert!(collect_simd(&last_only, count, 0).is_empty());

                // Duplicate tags at every position, verifying early Break stops immediately.
                let mut dup = vec![0xABu8; padded_len];
                dup[count..].fill(0);
                let target_idx = count / 2;
                let mut visited = Vec::new();
                let res: std::result::Result<ControlFlow<usize>, ()> =
                    scan_tags(&dup, count, 0xAB, |idx| {
                        visited.push(idx);
                        if idx == target_idx {
                            Ok(ControlFlow::Break(idx))
                        } else {
                            Ok(ControlFlow::Continue(()))
                        }
                    });
                assert_eq!(res, Ok(ControlFlow::Break(target_idx)));
                assert_eq!(visited, (0..=target_idx).collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn simd_propagates_callback_errors_immediately() {
        let mut tags = vec![0x11u8; 64];
        tags[35..].fill(0);
        let mut visited = Vec::new();
        let res: std::result::Result<ControlFlow<()>, usize> = scan_tags(&tags, 35, 0x11, |idx| {
            visited.push(idx);
            if idx == 19 {
                Err(idx)
            } else {
                Ok(ControlFlow::Continue(()))
            }
        });
        assert_eq!(res, Err(19));
        assert_eq!(visited, (0..=19).collect::<Vec<_>>());
    }

    #[test]
    fn key_tag_matches_inline_and_external_conventions() {
        // Sequential big-endian keys should spread across many distinct tags (avalanche check).
        let mut seen = [false; 256];
        for n in 0u32..512 {
            let mut key = [0u8; 16];
            key[12..].copy_from_slice(&n.to_be_bytes());
            seen[usize::from(inline_key_tag(&key))] = true;
            assert_eq!(target_key_tag(&key), inline_key_tag(&key));
        }
        let distinct = seen.iter().filter(|&&hit| hit).count();
        assert!(distinct > 180, "poor inline_key_tag avalanche: {distinct}");

        // External key (> 256 B) uses blake3(key)[0].
        let external = vec![0x5Au8; super::super::node::INLINE + 1];
        assert_eq!(
            target_key_tag(&external),
            blake3::hash(&external).as_bytes()[0]
        );
    }
}
