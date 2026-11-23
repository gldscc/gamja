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

use model::{ChunkId, Error, Result};

use crate::{
    RecoveryReport, STRIPE_CHUNK_BYTES,
    galois::{GF_EXP, gf_mul, gf_pow, select_and_invert_rows},
    rs::borrow_dst_src,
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalXorStep {
    target: usize,
    sources: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatrixStep {
    targets: Vec<usize>,
    sources: Vec<usize>,
    /// Row-major `targets.len() x sources.len()` decode coefficients.
    coeffs: Vec<u8>,
}

/// Reusable, zero-allocation-per-stripe decoding plan for [`LocalReconstructionCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LrcDecodePlan {
    data_shards: usize,
    local_parities: usize,
    global_parities: usize,
    local_data_steps: Vec<LocalXorStep>,
    matrix_step: Option<MatrixStep>,
    missing_local_steps: Vec<LocalXorStep>,
    missing_global: Vec<usize>,
    /// Sorted surviving shard indices read when executing this plan.
    shards_read: Vec<usize>,
}

impl LrcDecodePlan {
    /// Returns the sorted surviving shard indices read by this plan.
    pub fn shards_read(&self) -> &[usize] {
        &self.shards_read
    }

    /// Returns true if reconstruction uses ONLY local XOR steps (no global
    /// parities or matrix elimination).
    pub fn is_local_only(&self) -> bool {
        self.matrix_step.is_none() && self.missing_global.is_empty()
    }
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

        Ok(())
    }

    /// Pure-XOR local recovery of a single missing data or local-parity shard
    /// reading ONLY its `k / l` local peer shards.
    pub fn reconstruct_local<S: AsRef<[u8]>>(
        &self,
        missing_shard: usize,
        peer_shards: &[S],
        dst: &mut [u8],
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

        for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);
            let out = &mut dst[offset..end];
            out.copy_from_slice(&peer_shards[0].as_ref()[offset..end]);
            for peer in &peer_shards[1..] {
                simd::xor_slices(out, &peer.as_ref()[offset..end]);
            }
        }

        Ok(())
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

    /// Computes a reusable decode plan for `present` (`k + l + r` entries).
    ///
    /// Pass 1 peels any local group missing 1 data shard via pure XOR (`k / l` reads).
    /// Pass 2 solves remaining missing data shards via rank-revealing Gaussian
    /// elimination over surviving local and global parity rows.
    /// Pass 3 re-encodes any missing local or global parities.
    /// Fails closed with [`Error::Corruption`] if the remaining system is rank-deficient.
    pub fn plan_reconstruct(&self, present: &[bool]) -> Result<LrcDecodePlan> {
        let total = self.total_shards();
        if present.len() != total {
            return Err(Error::InvalidArgument(
                "LRC presence bitmap length mismatch",
            ));
        }

        let k = self.data_shards;
        let l = self.local_parities;
        let r = self.global_parities;
        let g = self.group_size;

        let mut known = present.to_vec();
        let mut read_mask = vec![false; total];
        let mut local_data_steps = Vec::new();

        // Pass 1: Local-peel XOR for any group with exactly 1 missing data shard
        // and a surviving local parity shard.
        for grp in 0..l {
            let local_idx = k + grp;
            if !known[local_idx] {
                continue;
            }
            let start = grp * g;
            let end = start + g;
            let mut missing_in_group = None;
            let mut missing_count = 0usize;
            for (j, &is_known) in known[start..end].iter().enumerate() {
                if !is_known {
                    missing_in_group = Some(start + j);
                    missing_count += 1;
                }
            }
            if missing_count == 1
                && let Some(target) = missing_in_group
            {
                let mut sources = Vec::with_capacity(g);
                for (j, read_slot) in read_mask.iter_mut().enumerate().take(end).skip(start) {
                    if j != target {
                        sources.push(j);
                        *read_slot = true;
                    }
                }
                sources.push(local_idx);
                read_mask[local_idx] = true;
                local_data_steps.push(LocalXorStep { target, sources });
                known[target] = true;
            }
        }

        // Pass 2: Rank-revealing Gaussian elimination for remaining missing data shards.
        let missing_data: Vec<usize> = (0..k).filter(|&j| !known[j]).collect();
        let known_data: Vec<usize> = (0..k).filter(|&j| known[j]).collect();
        let mut matrix_step = None;

        if !missing_data.is_empty() {
            let t = missing_data.len();
            let mut candidate_shard_ids = Vec::with_capacity(l + r);
            let mut candidate_full_rows: Vec<Vec<u8>> = Vec::with_capacity(l + r);
            let mut candidate_proj_rows: Vec<Vec<u8>> = Vec::with_capacity(l + r);

            // Prefer surviving local parities whose group touches missing_data.
            for grp in 0..l {
                let local_idx = k + grp;
                if !present[local_idx] {
                    continue;
                }
                let start = grp * g;
                let end = start + g;
                let touches_missing = missing_data.iter().any(|&m| m >= start && m < end);
                if !touches_missing {
                    continue;
                }
                let mut full_row = vec![0u8; k];
                full_row[start..end].fill(1);
                let proj_row = missing_data.iter().map(|&m| full_row[m]).collect();
                candidate_shard_ids.push(local_idx);
                candidate_full_rows.push(full_row);
                candidate_proj_rows.push(proj_row);
            }

            // Follow with surviving global parities.
            for i in 0..r {
                let global_idx = k + l + i;
                if !present[global_idx] {
                    continue;
                }
                let row = self.global_row(i);
                let proj_row = missing_data.iter().map(|&m| row[m]).collect();
                candidate_shard_ids.push(global_idx);
                candidate_full_rows.push(row.to_vec());
                candidate_proj_rows.push(proj_row);
            }

            let (selected, inv) =
                select_and_invert_rows(&candidate_proj_rows, t).ok_or_else(|| {
                    Error::Corruption(format!(
                        "unrecoverable erasure pattern for LRC({k}, {l}, {r})"
                    ))
                })?;

            // Build raw coefficients over [chosen_parities..., known_data...], then
            // prune columns that are identically zero across all `t` target rows.
            let raw_src_count = t + known_data.len();
            let mut raw_sources = Vec::with_capacity(raw_src_count);
            for &sel in &selected {
                raw_sources.push(candidate_shard_ids[sel]);
            }
            raw_sources.extend_from_slice(&known_data);

            let mut raw_coeffs = vec![0u8; t * raw_src_count];
            for a in 0..t {
                for b in 0..t {
                    raw_coeffs[a * raw_src_count + b] = inv[a * t + b];
                }
                for (idx, &d_j) in known_data.iter().enumerate() {
                    let mut acc = 0u8;
                    for (b, &sel) in selected.iter().enumerate() {
                        acc ^= gf_mul(inv[a * t + b], candidate_full_rows[sel][d_j]);
                    }
                    raw_coeffs[a * raw_src_count + t + idx] = acc;
                }
            }

            let active_cols: Vec<usize> = (0..raw_src_count)
                .filter(|&col| (0..t).any(|a| raw_coeffs[a * raw_src_count + col] != 0))
                .collect();
            let active_count = active_cols.len();
            let mut sources = Vec::with_capacity(active_count);
            for &col in &active_cols {
                let src = raw_sources[col];
                sources.push(src);
                if present[src] {
                    read_mask[src] = true;
                }
            }

            let mut coeffs = vec![0u8; t * active_count];
            for a in 0..t {
                for (new_col, &old_col) in active_cols.iter().enumerate() {
                    coeffs[a * active_count + new_col] = raw_coeffs[a * raw_src_count + old_col];
                }
            }

            matrix_step = Some(MatrixStep {
                targets: missing_data,
                sources,
                coeffs,
            });
        }

        // Pass 3: Re-encode any missing local or global parities from the k data shards.
        let mut missing_local_steps = Vec::new();
        for grp in 0..l {
            let local_idx = k + grp;
            if !present[local_idx] {
                let start = grp * g;
                let end = start + g;
                let sources: Vec<usize> = (start..end).collect();
                for &j in &sources {
                    if present[j] {
                        read_mask[j] = true;
                    }
                }
                missing_local_steps.push(LocalXorStep {
                    target: local_idx,
                    sources,
                });
            }
        }

        let mut missing_global = Vec::new();
        for i in 0..r {
            let global_idx = k + l + i;
            if !present[global_idx] {
                missing_global.push(i);
                for (j, &is_present) in present[..k].iter().enumerate() {
                    if is_present {
                        read_mask[j] = true;
                    }
                }
            }
        }

        let shards_read = (0..total).filter(|&i| read_mask[i]).collect();

        Ok(LrcDecodePlan {
            data_shards: k,
            local_parities: l,
            global_parities: r,
            local_data_steps,
            matrix_step,
            missing_local_steps,
            missing_global,
            shards_read,
        })
    }

    /// Executes a precomputed [`LrcDecodePlan`] in place with zero heap allocations.
    pub fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &LrcDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        if plan.data_shards != self.data_shards
            || plan.local_parities != self.local_parities
            || plan.global_parities != self.global_parities
        {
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
        if shard_len == 0
            || (plan.local_data_steps.is_empty()
                && plan.matrix_step.is_none()
                && plan.missing_local_steps.is_empty()
                && plan.missing_global.is_empty())
        {
            return Ok(());
        }

        for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);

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

        Ok(())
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
        Ok(plan.shards_read)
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
