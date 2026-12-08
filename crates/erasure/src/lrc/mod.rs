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

use std::ops::Range;

#[cfg(test)]
use crate::RecoveryReport;
use crate::{
    galois::{GF_EXP, gf_pow},
    simd,
    stripe::{
        StripeReconstructSpec, borrow_dst_src, gf_mul_acc_indexed, gf_mul_acc_parity,
        gf_mul_acc_slices, run_stripe_encode, run_stripe_reconstruct, stripe_worker_count,
        stripe_worker_count_for,
    },
};
#[cfg(test)]
use model::ChunkId;
use model::{Error, Result, STRIPE_CHUNK_BYTES};
use plan::LocalXorStep;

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
            return Err(Error::InvalidArgument(
                "LRC data_shards must be >= 1".into(),
            ));
        }
        if local_parities == 0 {
            return Err(Error::InvalidArgument(
                "LRC local_parities must be >= 1".into(),
            ));
        }
        if global_parities == 0 {
            return Err(Error::InvalidArgument(
                "LRC global_parities must be >= 1".into(),
            ));
        }
        if !data_shards.is_multiple_of(local_parities) {
            return Err(Error::InvalidArgument(
                "LRC data_shards must be evenly divisible by local_parities".into(),
            ));
        }
        let total = data_shards
            .checked_add(local_parities)
            .and_then(|v| v.checked_add(global_parities))
            .ok_or(Error::InvalidArgument("LRC shard count overflow".into()))?;
        if total > 255 {
            return Err(Error::InvalidArgument(
                "LRC total shards must be <= 255".into(),
            ));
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
                "shard does not belong to a local reconstruction group".into(),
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
        self.encode_inner(data, parity, None)
    }

    #[doc(hidden)]
    pub fn encode_with_workers<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        workers: usize,
    ) -> Result<()> {
        self.encode_inner(data, parity, Some(workers))
    }

    #[cfg(test)]
    pub(crate) fn encode_serial<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        self.encode_inner(data, parity, Some(1))
    }

    fn encode_inner<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        if data.len() != self.data_shards {
            return Err(Error::InvalidArgument(
                "LRC data shard count mismatch".into(),
            ));
        }
        if parity.len() != self.parity_shards() {
            return Err(Error::InvalidArgument(
                "LRC parity shard count mismatch".into(),
            ));
        }

        let shard_len = data[0].as_ref().len();
        if data.iter().any(|d| d.as_ref().len() != shard_len)
            || parity.iter_mut().any(|p| p.as_mut().len() != shard_len)
        {
            return Err(Error::InvalidArgument(
                "all LRC shards must have equal length".into(),
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        let workers = match forced_workers {
            Some(max_workers) => stripe_worker_count_for(shard_len, max_workers),
            None => stripe_worker_count(shard_len),
        };
        if workers <= 1 {
            self.encode_range(data, parity, 0..shard_len);
            return Ok(());
        }

        let codec = self.clone();
        run_stripe_encode(
            data,
            parity,
            shard_len,
            workers,
            |range, d, p| self.encode_range(d, p, range),
            move |data_part, parity_part, len| {
                codec.encode_range(data_part, parity_part, 0..len);
            },
        )
    }

    fn encode_range<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        range: Range<usize>,
    ) {
        for offset in (range.start..range.end).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(range.end);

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
                gf_mul_acc_slices(
                    &mut global_parity.as_mut()[offset..end],
                    data,
                    row,
                    offset..end,
                );
            }
        }
    }

    /// Pure-XOR local recovery of a single missing data or local-parity shard
    /// reading ONLY its `k / l` local peer shards.
    pub fn reconstruct_local<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
    ) -> Result<()> {
        self.reconstruct_local_inner(missing_shard, peer_shards, dst, None)
    }

    #[doc(hidden)]
    pub fn reconstruct_local_with_workers<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
        workers: usize,
    ) -> Result<()> {
        self.reconstruct_local_inner(missing_shard, peer_shards, dst, Some(workers))
    }

    #[cfg(test)]
    pub(crate) fn reconstruct_local_serial<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
    ) -> Result<()> {
        self.reconstruct_local_inner(missing_shard, peer_shards, dst, Some(1))
    }

    fn reconstruct_local_inner<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        if self.local_group(missing_shard).is_none() {
            return Err(Error::InvalidArgument(
                "shard does not belong to a local reconstruction group".into(),
            ));
        }
        if peer_shards.len() != self.group_size {
            return Err(Error::InvalidArgument(
                "LRC local recovery requires exactly k / l peer shards".into(),
            ));
        }
        let shard_len = dst.len();
        if peer_shards.iter().any(|s| s.as_ref().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC local peer shards must match destination length".into(),
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        let workers = match forced_workers {
            Some(max_workers) => stripe_worker_count_for(shard_len, max_workers),
            None => stripe_worker_count(shard_len),
        };
        if workers <= 1 {
            xor_peers_range(peer_shards, dst, 0..shard_len);
            return Ok(());
        }

        let mut dst_slice = [dst];
        run_stripe_encode(
            peer_shards,
            &mut dst_slice,
            shard_len,
            workers,
            |range, peers, out| xor_peers_range(peers, out[0], range),
            |peer_chunks, out_chunks, len| {
                xor_peers_range(peer_chunks, &mut out_chunks[0], 0..len);
            },
        )
    }

    /// BLAKE3-verified local single-shard repair reading and hashing ONLY the
    /// `k / l` peer shards in `missing_shard`'s local group.
    ///
    /// Fails closed with [`Error::Corruption`] if any local peer or the
    /// reconstructed shard fails BLAKE3 verification (caller can escalate to
    /// full [`crate::reconstruct_verified`]).
    #[cfg(test)]
    pub(crate) fn reconstruct_local_verified<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
        expected_hashes: &[ChunkId],
    ) -> Result<RecoveryReport> {
        if expected_hashes.len() != self.total_shards() {
            return Err(Error::InvalidArgument(
                "expected hash count mismatch".into(),
            ));
        }
        let peer_indices = self.local_repair_inputs(missing_shard)?;
        if peer_shards.len() != peer_indices.len() {
            return Err(Error::InvalidArgument(
                "LRC local recovery requires exactly k / l peer shards".into(),
            ));
        }
        let shard_len = dst.len();
        if peer_shards.iter().any(|s| s.as_ref().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC local peer shards must match destination length".into(),
            ));
        }
        for (&idx, peer) in peer_indices.iter().zip(peer_shards.iter()) {
            let actual = ChunkId::from_bytes(peer.as_ref());
            if actual != expected_hashes[idx] {
                return Err(Error::Corruption(
                    format!("LRC local peer shard {idx} failed BLAKE3 verification").into(),
                ));
            }
        }

        self.reconstruct_local(missing_shard, peer_shards, dst)?;

        let reconstructed_hash = ChunkId::from_bytes(dst);
        if reconstructed_hash != expected_hashes[missing_shard] {
            return Err(Error::Corruption(
                format!("reconstructed LRC shard {missing_shard} failed BLAKE3 verification")
                    .into(),
            ));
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
        self.reconstruct_with_plan_inner(plan, shards, None)
    }

    #[doc(hidden)]
    pub fn reconstruct_with_plan_workers<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
        workers: usize,
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, Some(workers))
    }

    #[cfg(test)]
    pub(crate) fn reconstruct_with_plan_serial<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, Some(1))
    }

    fn reconstruct_with_plan_inner<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        if !plan.matches_codec(self.data_shards, self.local_parities, self.global_parities) {
            return Err(Error::InvalidArgument(
                "LRC decode plan does not match codec parameters".into(),
            ));
        }
        if shards.len() != self.total_shards() {
            return Err(Error::InvalidArgument(
                "LRC shard buffer count mismatch".into(),
            ));
        }

        let shard_len = shards[0].as_mut().len();
        if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all LRC shards must have equal length".into(),
            ));
        }
        if shard_len == 0 || plan.is_noop() {
            return Ok(());
        }

        let workers = match forced_workers {
            Some(max_workers) => stripe_worker_count_for(shard_len, max_workers),
            None => stripe_worker_count(shard_len),
        };
        if workers <= 1 {
            self.reconstruct_chunk_range(plan, shards, 0..shard_len);
            return Ok(());
        }

        let write_indices = plan.write_indices();
        let codec = self.clone();
        let plan_owned = plan.clone();
        run_stripe_reconstruct(
            shards,
            StripeReconstructSpec {
                read_indices: plan.shards_read(),
                write_indices: &write_indices,
                shard_len,
                workers,
            },
            |range, local_shards| {
                self.reconstruct_chunk_range(plan, local_shards, range);
            },
            move |remote_shards, len| {
                codec.reconstruct_chunk_range(&plan_owned, remote_shards, 0..len);
            },
        )
    }

    fn reconstruct_chunk_range<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
        range: Range<usize>,
    ) {
        for offset in (range.start..range.end).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(range.end);

            // Pass 1: Local-peel XOR data shards.
            for step in &plan.local_data_steps {
                apply_xor_step(shards, step, offset, end);
            }

            // Pass 2: Matrix-solved data shards.
            if let Some(step) = &plan.matrix_step {
                let src_count = step.sources.len();
                for (a, &dst_idx) in step.targets.iter().enumerate() {
                    let row = &step.coeffs[a * src_count..(a + 1) * src_count];
                    gf_mul_acc_indexed(shards, dst_idx, &step.sources, row, offset, end);
                }
            }

            // Pass 3: Re-encode missing local parities.
            for step in &plan.missing_local_steps {
                apply_xor_step(shards, step, offset, end);
            }

            // Pass 3b: Re-encode missing global parities.
            for &global_idx in &plan.missing_global {
                let dst_idx = self.data_shards + self.local_parities + global_idx;
                gf_mul_acc_parity(shards, dst_idx, self.global_row(global_idx), offset, end);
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

fn xor_peers_range<S: AsRef<[u8]>>(peer_shards: &[S], dst: &mut [u8], range: Range<usize>) {
    for offset in (range.start..range.end).step_by(STRIPE_CHUNK_BYTES) {
        let end = (offset + STRIPE_CHUNK_BYTES).min(range.end);
        let out = &mut dst[offset..end];
        out.copy_from_slice(&peer_shards[0].as_ref()[offset..end]);
        for peer in &peer_shards[1..] {
            simd::xor_slices(out, &peer.as_ref()[offset..end]);
        }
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
mod tests;
