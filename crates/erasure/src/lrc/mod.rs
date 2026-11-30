//! Local Reconstruction Codes `LRC(k, l, r)` over `GF(2^8)`.
//!
//! Layout of `k + l + r` shards:
//! - `0 .. k`: data shards partitioned evenly into `l` disjoint local groups of size `k / l`.
//! - `k .. k + l`: local XOR parity shards (`L_g = XOR_{j in G_g} D_j`).
//! - `k + l .. k + l + r`: global parities with Vandermonde rows starting at power 1
//!   (`M_global[i, j] = alpha_j^(i + 1)` where `alpha_j = GF_EXP[j]`).
//!
//! Any single-shard loss inside a local group recovers by pure XOR reading ONLY
//! `k / l` local shards (zero reads from other groups or global parities).
//! Multi-shard losses fall back to rank-revealing Gaussian elimination over
//! surviving data + local + global rows, failing closed with [`Error::Corruption`]
//! if the erasure pattern is unrecoverable.

#![forbid(unsafe_code)]

mod plan;

pub use plan::LrcDecodePlan;

use model::{ChunkId, Error, Result};
use plan::LocalXorStep;

use crate::{
    RecoveryReport, STRIPE_CHUNK_BYTES,
    galois::{GF_EXP, gf_pow},
    rs::{borrow_dst_src, for_each_stripe_partition, stripe_worker_ranges},
    simd,
};

/// Local Reconstruction Code `LRC(k, l, r)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReconstructionCode {
    data_shards: usize,
    local_parities: usize,
    global_parities: usize,
    group_size: usize,
    /// Row-major `global_parities x data_shards` Vandermonde parity matrix
    /// (`alpha_j^(i + 1)` where `alpha_j = GF_EXP[j]`).
    global_matrix: Vec<u8>,
}

impl LocalReconstructionCode {
    /// Creates a new `LRC(data_shards, local_parities, global_parities)` codec.
    ///
    /// Requires `data_shards >= 1`, `local_parities >= 1`, `global_parities >= 1`,
    /// `data_shards % local_parities == 0`, and `data_shards + local_parities + global_parities <= 255`.
    pub fn new(data_shards: usize, local_parities: usize, global_parities: usize) -> Result<Self> {
        if data_shards == 0 {
            return Err(Error::InvalidArgument("LRC data_shards must be >= 1"));
        }
        if local_parities == 0 {
            return Err(Error::InvalidArgument("LRC local_parities must be >= 1"));
        }
        if global_parities == 0 {
            return Err(Error::InvalidArgument("LRC global_parities must be >= 1"));
        }
        if !data_shards.is_multiple_of(local_parities) {
            return Err(Error::InvalidArgument(
                "LRC data_shards must be evenly divisible by local_parities",
            ));
        }
        let total = data_shards
            .checked_add(local_parities)
            .and_then(|v| v.checked_add(global_parities))
            .ok_or(Error::InvalidArgument("LRC shard count overflow"))?;
        if total > 255 {
            return Err(Error::InvalidArgument("LRC total shards must be <= 255"));
        }

        let group_size = data_shards / local_parities;
        let mut global_matrix = vec![0u8; global_parities * data_shards];
        for i in 0..global_parities {
            let power = i + 1;
            for j in 0..data_shards {
                let alpha_j = GF_EXP[j];
                global_matrix[i * data_shards + j] = gf_pow(alpha_j, power);
            }
        }

        Ok(Self {
            data_shards,
            local_parities,
            global_parities,
            group_size,
            global_matrix,
        })
    }

    /// Number of data shards (`k`).
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    /// Number of local XOR parity shards (`l`).
    pub fn local_parities(&self) -> usize {
        self.local_parities
    }

    /// Number of global parity shards (`r`).
    pub fn global_parities(&self) -> usize {
        self.global_parities
    }

    /// Total parity shards (`l + r`).
    pub fn parity_shards(&self) -> usize {
        self.local_parities + self.global_parities
    }

    /// Total shards per stripe (`k + l + r`).
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.local_parities + self.global_parities
    }

    /// Number of data shards per local parity group (`k / l`).
    pub fn group_size(&self) -> usize {
        self.group_size
    }

    /// Returns the `data_shards`-length encoding row for global parity `global_idx`.
    pub fn global_row(&self, global_idx: usize) -> &[u8] {
        let start = global_idx * self.data_shards;
        &self.global_matrix[start..start + self.data_shards]
    }

    /// Returns the local group index (`0..l`) for any data or local-parity shard,
    /// or `None` for global parities and out-of-range indices.
    pub fn local_group(&self, shard_idx: usize) -> Option<usize> {
        if shard_idx < self.data_shards {
            Some(shard_idx / self.group_size)
        } else if shard_idx < self.data_shards + self.local_parities {
            Some(shard_idx - self.data_shards)
        } else {
            None
        }
    }

    /// Returns the exact `k / l` local peer shard indices required for pure-XOR
    /// single-shard recovery of `missing_shard`.
    pub fn local_repair_inputs(&self, missing_shard: usize) -> Result<Vec<usize>> {
        let Some(grp) = self.local_group(missing_shard) else {
            return Err(Error::InvalidArgument(
                "shard does not belong to a local reconstruction group",
            ));
        };
        let start = grp * self.group_size;
        let end = start + self.group_size;
        let local_idx = self.data_shards + grp;

        let mut inputs = Vec::with_capacity(self.group_size);
        for j in start..end {
            if j != missing_shard {
                inputs.push(j);
            }
        }
        if local_idx != missing_shard {
            inputs.push(local_idx);
        }
        Ok(inputs)
    }

    /// Encodes `data` (`k` slices) into `parity` (`l` local XOR parities followed
    /// by `r` global Vandermonde parities) with zero per-stripe allocations.
    pub fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        self.encode_inner(data, parity, true)
    }

    #[cfg(test)]
    pub(crate) fn encode_serial<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        self.encode_inner(data, parity, false)
    }

    fn encode_inner<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        allow_parallel: bool,
    ) -> Result<()> {
        if data.len() != self.data_shards {
            return Err(Error::InvalidArgument("LRC data shard count mismatch"));
        }
        if parity.len() != self.parity_shards() {
            return Err(Error::InvalidArgument("LRC parity shard count mismatch"));
        }

        let shard_len = data[0].as_ref().len();
        if data.iter().any(|d| d.as_ref().len() != shard_len)
            || parity.iter_mut().any(|p| p.as_mut().len() != shard_len)
        {
            return Err(Error::InvalidArgument(
                "all LRC shards must have equal length",
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        let ranges = if allow_parallel {
            stripe_worker_ranges(shard_len)
        } else {
            Vec::new()
        };
        if ranges.is_empty() {
            for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
                let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);

                for (grp, local_parity) in parity[..self.local_parities].iter_mut().enumerate() {
                    let start = grp * self.group_size;
                    let dst = &mut local_parity.as_mut()[offset..end];
                    dst.copy_from_slice(&data[start].as_ref()[offset..end]);
                    for data_shard in &data[start + 1..start + self.group_size] {
                        simd::xor_slices(dst, &data_shard.as_ref()[offset..end]);
                    }
                }

                for (i, global_parity) in parity[self.local_parities..].iter_mut().enumerate() {
                    let row = self.global_row(i);
                    let dst = &mut global_parity.as_mut()[offset..end];
                    simd::gf_mul_slice(dst, &data[0].as_ref()[offset..end], row[0]);
                    for (j, data_shard) in data.iter().enumerate().skip(1) {
                        simd::gf_mul_add(dst, &data_shard.as_ref()[offset..end], row[j]);
                    }
                }
            }
            return Ok(());
        }

        let data_slices: Vec<&[u8]> = data.iter().map(AsRef::as_ref).collect();
        let parity_slices: Vec<&mut [u8]> = parity.iter_mut().map(AsMut::as_mut).collect();
        for_each_stripe_partition(parity_slices, &ranges, |base_offset, parity_part| {
            let local_len = parity_part[0].len();
            for local_offset in (0..local_len).step_by(STRIPE_CHUNK_BYTES) {
                let local_end = (local_offset + STRIPE_CHUNK_BYTES).min(local_len);
                let g_start = base_offset + local_offset;
                let g_end = base_offset + local_end;

                for (grp, local_parity) in parity_part[..self.local_parities].iter_mut().enumerate()
                {
                    let start = grp * self.group_size;
                    let dst = &mut local_parity[local_offset..local_end];
                    dst.copy_from_slice(&data_slices[start][g_start..g_end]);
                    for data_shard in &data_slices[start + 1..start + self.group_size] {
                        simd::xor_slices(dst, &data_shard[g_start..g_end]);
                    }
                }

                for (i, global_parity) in parity_part[self.local_parities..].iter_mut().enumerate()
                {
                    let row = self.global_row(i);
                    let dst = &mut global_parity[local_offset..local_end];
                    simd::gf_mul_slice(dst, &data_slices[0][g_start..g_end], row[0]);
                    for (j, data_shard) in data_slices.iter().enumerate().skip(1) {
                        simd::gf_mul_add(dst, &data_shard[g_start..g_end], row[j]);
                    }
                }
            }
        })
    }

    /// Pure-XOR local recovery of a single missing data or local-parity shard
    /// reading ONLY its `k / l` local peer shards.
    pub fn reconstruct_local<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
    ) -> Result<()> {
        self.reconstruct_local_inner(missing_shard, peer_shards, dst, true)
    }

    #[cfg(test)]
    pub(crate) fn reconstruct_local_serial<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
    ) -> Result<()> {
        self.reconstruct_local_inner(missing_shard, peer_shards, dst, false)
    }

    fn reconstruct_local_inner<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
        allow_parallel: bool,
    ) -> Result<()> {
        if self.local_group(missing_shard).is_none() {
            return Err(Error::InvalidArgument(
                "shard does not belong to a local reconstruction group",
            ));
        }
        if peer_shards.len() != self.group_size {
            return Err(Error::InvalidArgument(
                "LRC local recovery requires exactly k / l peer shards",
            ));
        }
        let shard_len = dst.len();
        if peer_shards.iter().any(|s| s.as_ref().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC local peer shards must match destination length",
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        let ranges = if allow_parallel {
            stripe_worker_ranges(shard_len)
        } else {
            Vec::new()
        };
        if ranges.is_empty() {
            for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
                let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);
                let out = &mut dst[offset..end];
                out.copy_from_slice(&peer_shards[0].as_ref()[offset..end]);
                for peer in &peer_shards[1..] {
                    simd::xor_slices(out, &peer.as_ref()[offset..end]);
                }
            }
            return Ok(());
        }

        let peer_slices: Vec<&[u8]> = peer_shards.iter().map(AsRef::as_ref).collect();
        for_each_stripe_partition(vec![dst], &ranges, |base_offset, dst_part| {
            let out_buf = &mut dst_part[0];
            let local_len = out_buf.len();
            for local_offset in (0..local_len).step_by(STRIPE_CHUNK_BYTES) {
                let local_end = (local_offset + STRIPE_CHUNK_BYTES).min(local_len);
                let g_start = base_offset + local_offset;
                let g_end = base_offset + local_end;
                let out = &mut out_buf[local_offset..local_end];
                out.copy_from_slice(&peer_slices[0][g_start..g_end]);
                for peer in &peer_slices[1..] {
                    simd::xor_slices(out, &peer[g_start..g_end]);
                }
            }
        })
    }

    /// BLAKE3-verified local single-shard repair reading and hashing ONLY the
    /// `k / l` peer shards in `missing_shard`'s local group.
    ///
    /// Fails closed with [`Error::Corruption`] if any local peer or the
    /// reconstructed shard fails BLAKE3 verification (caller can escalate to
    /// full [`crate::reconstruct_verified`]).
    pub fn reconstruct_local_verified<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
        expected_hashes: &[ChunkId],
    ) -> Result<RecoveryReport> {
        if expected_hashes.len() != self.total_shards() {
            return Err(Error::InvalidArgument("expected hash count mismatch"));
        }
        let peer_indices = self.local_repair_inputs(missing_shard)?;
        if peer_shards.len() != peer_indices.len() {
            return Err(Error::InvalidArgument(
                "LRC local recovery requires exactly k / l peer shards",
            ));
        }
        let shard_len = dst.len();
        if peer_shards.iter().any(|s| s.as_ref().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC local peer shards must match destination length",
            ));
        }
        for (&idx, peer) in peer_indices.iter().zip(peer_shards.iter()) {
            let actual = ChunkId::from_bytes(peer.as_ref());
            if actual != expected_hashes[idx] {
                return Err(Error::Corruption(format!(
                    "LRC local peer shard {idx} failed BLAKE3 verification"
                )));
            }
        }

        self.reconstruct_local(missing_shard, peer_shards, dst)?;

        let reconstructed_hash = ChunkId::from_bytes(dst);
        if reconstructed_hash != expected_hashes[missing_shard] {
            return Err(Error::Corruption(format!(
                "reconstructed LRC shard {missing_shard} failed BLAKE3 verification"
            )));
        }

        Ok(RecoveryReport {
            corrupted_shards: Vec::new(),
            reconstructed_shards: vec![missing_shard],
            shards_read: peer_indices,
        })
    }

    /// Executes a precomputed [`LrcDecodePlan`] in place with zero heap allocations.
    pub fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, true)
    }

    #[cfg(test)]
    pub(crate) fn reconstruct_with_plan_serial<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, false)
    }

    fn reconstruct_with_plan_inner<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
        allow_parallel: bool,
    ) -> Result<()> {
        if !plan.matches_codec(self.data_shards, self.local_parities, self.global_parities) {
            return Err(Error::InvalidArgument(
                "LRC decode plan does not match codec parameters",
            ));
        }
        if shards.len() != self.total_shards() {
            return Err(Error::InvalidArgument("LRC shard buffer count mismatch"));
        }

        let shard_len = shards[0].as_mut().len();
        if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC shards must have equal length",
            ));
        }
        if shard_len == 0 || plan.is_noop() {
            return Ok(());
        }

        let ranges = if allow_parallel {
            stripe_worker_ranges(shard_len)
        } else {
            Vec::new()
        };
        if ranges.is_empty() {
            self.reconstruct_chunk_range(plan, shards, shard_len);
            return Ok(());
        }

        let shard_slices: Vec<&mut [u8]> = shards.iter_mut().map(AsMut::as_mut).collect();
        for_each_stripe_partition(shard_slices, &ranges, |_base_offset, shard_part| {
            let local_len = shard_part[0].len();
            self.reconstruct_chunk_range(plan, shard_part, local_len);
        })
    }

    fn reconstruct_chunk_range<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
        len: usize,
    ) {
        for offset in (0..len).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(len);

            // Pass 1: Local-peel XOR data shards.
            for step in &plan.local_data_steps {
                apply_xor_step(shards, step, offset, end);
            }

            // Pass 2: Matrix-solved data shards.
            if let Some(step) = &plan.matrix_step {
                let src_count = step.sources.len();
                for (a, &dst_idx) in step.targets.iter().enumerate() {
                    let mut initialized = false;
                    for (col, &src_idx) in step.sources.iter().enumerate() {
                        let coeff = step.coeffs[a * src_count + col];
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
            }

            // Pass 3: Re-encode missing local parities.
            for step in &plan.missing_local_steps {
                apply_xor_step(shards, step, offset, end);
            }

            // Pass 3b: Re-encode missing global parities.
            for &global_idx in &plan.missing_global {
                let dst_idx = self.data_shards + self.local_parities + global_idx;
                let row = self.global_row(global_idx);
                let (dst, src) = borrow_dst_src(shards, dst_idx, 0);
                simd::gf_mul_slice(&mut dst[offset..end], &src[offset..end], row[0]);
                for (j, &coeff) in row.iter().enumerate().skip(1) {
                    let (dst, src) = borrow_dst_src(shards, dst_idx, j);
                    simd::gf_mul_add(&mut dst[offset..end], &src[offset..end], coeff);
                }
            }
        }
    }

    /// Reconstructs all missing shards (`!present[i]`) in place and returns the
    /// sorted list of surviving shard indices read during reconstruction.
    pub fn reconstruct<S: AsMut<[u8]>>(
        &self,
        shards: &mut [S],
        present: &[bool],
    ) -> Result<Vec<usize>> {
        let plan = self.plan_reconstruct(present)?;
        self.reconstruct_with_plan(&plan, shards)?;
        Ok(plan.shards_read().to_vec())
    }
}

fn apply_xor_step<S: AsMut<[u8]>>(
    shards: &mut [S],
    step: &LocalXorStep,
    offset: usize,
    end: usize,
) {
    let Some((&first, rest)) = step.sources.split_first() else {
        shards[step.target].as_mut()[offset..end].fill(0);
        return;
    };
    let (dst, src) = borrow_dst_src(shards, step.target, first);
    dst[offset..end].copy_from_slice(&src[offset..end]);
    for &src_idx in rest {
        let (dst, src) = borrow_dst_src(shards, step.target, src_idx);
        simd::xor_slices(&mut dst[offset..end], &src[offset..end]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn lrc_parallel_encode_local_and_plan_match_serial_bit_exact() {
        let lrc = LocalReconstructionCode::new(6, 2, 2).unwrap();
        for &shard_len in &[256 * 1024, 300 * 1024 + 137] {
            let data: Vec<Vec<u8>> = (0..lrc.data_shards())
                .map(|i| test_bytes(0x4C52_4300 + i as u64, shard_len))
                .collect();
            let mut par_parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];
            let mut ser_parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];
            lrc.encode(&data, &mut par_parity).unwrap();
            lrc.encode_serial(&data, &mut ser_parity).unwrap();
            assert_eq!(par_parity, ser_parity);

            let mut all_shards = data;
            all_shards.extend(par_parity);

            // Local single-shard XOR repair parallel vs serial.
            let peer_indices = lrc.local_repair_inputs(2).unwrap();
            let peers: Vec<&[u8]> = peer_indices
                .iter()
                .map(|&idx| all_shards[idx].as_slice())
                .collect();
            let mut par_local = vec![0u8; shard_len];
            let mut ser_local = vec![0u8; shard_len];
            lrc.reconstruct_local(2, &peers, &mut par_local).unwrap();
            lrc.reconstruct_local_serial(2, &peers, &mut ser_local)
                .unwrap();
            assert_eq!(par_local, all_shards[2]);
            assert_eq!(par_local, ser_local);

            // Multi-shard matrix + local-peel + parity recovery parallel vs serial.
            let mut present = vec![true; lrc.total_shards()];
            present[0] = false;
            present[3] = false;
            present[6] = false;
            present[8] = false;
            let plan = lrc.plan_reconstruct(&present).unwrap();
            let mut par_shards = all_shards.clone();
            let mut ser_shards = all_shards;
            for &idx in &[0usize, 3, 6, 8] {
                par_shards[idx].fill(0x3C);
                ser_shards[idx].fill(0x3C);
            }
            lrc.reconstruct_with_plan(&plan, &mut par_shards).unwrap();
            lrc.reconstruct_with_plan_serial(&plan, &mut ser_shards)
                .unwrap();
            assert_eq!(par_shards, ser_shards);
        }
    }
}
