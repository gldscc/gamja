//! Systematic Reed-Solomon `RS(k, m)` erasure coding over `GF(2^8)` using a
//! column-scaled Cauchy generator matrix.
//!
//! Scaling column `j` by `C[0, j]^(-1)` preserves the MDS property (every square
//! submatrix remains invertible) while guaranteeing parity row `0` is all `1`s,
//! so `RS(k, 1)` encoding and single-data-shard recovery execute on pure XOR.

#![forbid(unsafe_code)]

use model::{Error, Result};

use crate::{
    STRIPE_CHUNK_BYTES,
    galois::{GF_INV, gf_mul, invert_square},
    simd,
};

/// Systematic Reed-Solomon `RS(k, m)` codec backed by a column-scaled Cauchy matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReedSolomon {
    data_shards: usize,
    parity_shards: usize,
    /// Row-major `parity_shards x data_shards` parity matrix. Row 0 is all `1`s.
    parity_matrix: Vec<u8>,
}

/// Reusable, zero-allocation-per-stripe decoding plan for [`ReedSolomon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsDecodePlan {
    data_shards: usize,
    parity_shards: usize,
    missing_data: Vec<usize>,
    missing_parity: Vec<usize>,
    source_shards: Vec<usize>,
    /// Row-major `missing_data.len() x source_shards.len()` decode coefficients.
    decode_matrix: Vec<u8>,
    /// Sorted surviving shard indices read when executing this plan.
    shards_read: Vec<usize>,
}

impl RsDecodePlan {
    /// Returns the sorted surviving shard indices read by this plan.
    pub fn shards_read(&self) -> &[usize] {
        &self.shards_read
    }

    /// Returns true if all data/parity reconstruction steps use only XOR/copy
    /// coefficients (`0` or `1`, no general GF multiplication).
    pub fn is_pure_xor(&self) -> bool {
        self.decode_matrix.iter().all(|&c| c <= 1) && self.missing_parity.iter().all(|&p| p == 0)
    }
}

impl ReedSolomon {
    /// Creates a new `RS(data_shards, parity_shards)` codec.
    ///
    /// Requires `data_shards >= 1`, `parity_shards >= 1`, and
    /// `data_shards + parity_shards <= 255`.
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        if data_shards == 0 {
            return Err(Error::InvalidArgument("RS data_shards must be >= 1"));
        }
        if parity_shards == 0 {
            return Err(Error::InvalidArgument("RS parity_shards must be >= 1"));
        }
        let total = data_shards
            .checked_add(parity_shards)
            .ok_or(Error::InvalidArgument("RS shard count overflow"))?;
        if total > 255 {
            return Err(Error::InvalidArgument(
                "RS data_shards + parity_shards must be <= 255",
            ));
        }

        // Standard Cauchy matrix C[i, j] = 1 / (x_i ^ y_j) with x_i = i (0..m)
        // and y_j = m + j (m..m+k), then column-scaled by C[0, j]^(-1) = (m + j).
        let mut parity_matrix = vec![0u8; parity_shards * data_shards];
        for i in 0..parity_shards {
            let x_i = i as u8;
            for j in 0..data_shards {
                let y_j = (parity_shards + j) as u8;
                let c_ij = GF_INV[(x_i ^ y_j) as usize];
                let scaled = gf_mul(c_ij, y_j);
                if i == 0 {
                    debug_assert_eq!(scaled, 1);
                }
                parity_matrix[i * data_shards + j] = scaled;
            }
        }

        Ok(Self {
            data_shards,
            parity_shards,
            parity_matrix,
        })
    }

    /// Number of data shards (`k`).
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    /// Number of parity shards (`m`).
    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    /// Total shards per stripe (`k + m`).
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Returns the `data_shards`-length encoding row for parity shard `parity_idx`.
    pub fn parity_row(&self, parity_idx: usize) -> &[u8] {
        let start = parity_idx * self.data_shards;
        &self.parity_matrix[start..start + self.data_shards]
    }

    /// Encodes `data` (`k` equal-length slices) into caller-supplied `parity`
    /// (`m` equal-length slices) without per-stripe heap allocations.
    pub fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        if data.len() != self.data_shards {
            return Err(Error::InvalidArgument("RS data shard count mismatch"));
        }
        if parity.len() != self.parity_shards {
            return Err(Error::InvalidArgument("RS parity shard count mismatch"));
        }

        let shard_len = data[0].as_ref().len();
        if data.iter().any(|d| d.as_ref().len() != shard_len)
            || parity.iter_mut().any(|p| p.as_mut().len() != shard_len)
        {
            return Err(Error::InvalidArgument(
                "all RS shards must have equal length",
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);
            for (p_idx, parity_shard) in parity.iter_mut().enumerate() {
                let row = self.parity_row(p_idx);
                let dst = &mut parity_shard.as_mut()[offset..end];
                simd::gf_mul_slice(dst, &data[0].as_ref()[offset..end], row[0]);
                for (j, data_shard) in data.iter().enumerate().skip(1) {
                    simd::gf_mul_add(dst, &data_shard.as_ref()[offset..end], row[j]);
                }
            }
        }

        Ok(())
    }

    /// Computes a reusable decode plan for the given `present` bitmap (`k + m` entries).
    ///
    /// Fails closed with [`Error::Corruption`] if fewer than `k` shards survive.
    pub fn plan_reconstruct(&self, present: &[bool]) -> Result<RsDecodePlan> {
        let total = self.total_shards();
        if present.len() != total {
            return Err(Error::InvalidArgument("RS presence bitmap length mismatch"));
        }

        let mut missing_data = Vec::new();
        let mut present_data = Vec::new();
        for (j, &is_present) in present[..self.data_shards].iter().enumerate() {
            if is_present {
                present_data.push(j);
            } else {
                missing_data.push(j);
            }
        }

        let mut missing_parity = Vec::new();
        let mut present_parity = Vec::new();
        for (p, &is_present) in present[self.data_shards..].iter().enumerate() {
            if is_present {
                present_parity.push(p);
            } else {
                missing_parity.push(p);
            }
        }

        if missing_data.is_empty() && missing_parity.is_empty() {
            return Ok(RsDecodePlan {
                data_shards: self.data_shards,
                parity_shards: self.parity_shards,
                missing_data,
                missing_parity,
                source_shards: Vec::new(),
                decode_matrix: Vec::new(),
                shards_read: Vec::new(),
            });
        }

        let t = missing_data.len();
        if t > present_parity.len() {
            return Err(Error::Corruption(format!(
                "insufficient surviving shards for RS({}, {}): need {}, have {}",
                self.data_shards,
                self.parity_shards,
                self.data_shards,
                present_data.len() + present_parity.len(),
            )));
        }

        if t == 0 {
            return Ok(RsDecodePlan {
                data_shards: self.data_shards,
                parity_shards: self.parity_shards,
                missing_data,
                missing_parity,
                source_shards: Vec::new(),
                decode_matrix: Vec::new(),
                shards_read: (0..self.data_shards).collect(),
            });
        }

        // Prefer lower-indexed parities first so parity 0 (all 1s) is always picked
        // for single-data-shard losses -> pure XOR fast path.
        let chosen_parities = &present_parity[..t];
        let mut sub = vec![0u8; t * t];
        for (a, &p) in chosen_parities.iter().enumerate() {
            let row = self.parity_row(p);
            for (b, &m_j) in missing_data.iter().enumerate() {
                sub[a * t + b] = row[m_j];
            }
        }

        let inv = invert_square(&sub, t).ok_or_else(|| {
            Error::Corruption(format!(
                "singular RS({}, {}) decode submatrix",
                self.data_shards, self.parity_shards
            ))
        })?;

        let mut source_shards = Vec::with_capacity(self.data_shards);
        for &p in chosen_parities {
            source_shards.push(self.data_shards + p);
        }
        source_shards.extend_from_slice(&present_data);

        let src_count = source_shards.len();
        let mut decode_matrix = vec![0u8; t * src_count];
        let mut read_mask = vec![false; total];

        for a in 0..t {
            for b in 0..t {
                let coeff = inv[a * t + b];
                decode_matrix[a * src_count + b] = coeff;
                if coeff != 0 {
                    read_mask[source_shards[b]] = true;
                }
            }
            for (idx, &d_j) in present_data.iter().enumerate() {
                let mut acc = 0u8;
                for (b, &p) in chosen_parities.iter().enumerate() {
                    acc ^= gf_mul(inv[a * t + b], self.parity_row(p)[d_j]);
                }
                decode_matrix[a * src_count + t + idx] = acc;
                if acc != 0 {
                    read_mask[d_j] = true;
                }
            }
        }

        if !missing_parity.is_empty() {
            for &d_j in &present_data {
                read_mask[d_j] = true;
            }
        }

        let shards_read = (0..total).filter(|&i| read_mask[i]).collect();

        Ok(RsDecodePlan {
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            missing_data,
            missing_parity,
            source_shards,
            decode_matrix,
            shards_read,
        })
    }

    /// Executes a precomputed [`RsDecodePlan`] in place with zero heap allocations.
    pub fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &RsDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        if plan.data_shards != self.data_shards || plan.parity_shards != self.parity_shards {
            return Err(Error::InvalidArgument(
                "RS decode plan does not match codec parameters",
            ));
        }
        if shards.len() != self.total_shards() {
            return Err(Error::InvalidArgument("RS shard buffer count mismatch"));
        }

        let shard_len = shards[0].as_mut().len();
        if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
            return Err(Error::InvalidArgument(
                "all RS shards must have equal length",
            ));
        }
        if shard_len == 0 || (plan.missing_data.is_empty() && plan.missing_parity.is_empty()) {
            return Ok(());
        }

        let src_count = plan.source_shards.len();
        for offset in (0..shard_len).step_by(STRIPE_CHUNK_BYTES) {
            let end = (offset + STRIPE_CHUNK_BYTES).min(shard_len);

            for (a, &dst_idx) in plan.missing_data.iter().enumerate() {
                let mut initialized = false;
                for (col, &src_idx) in plan.source_shards.iter().enumerate() {
                    let coeff = plan.decode_matrix[a * src_count + col];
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

            for &p_idx in &plan.missing_parity {
                let dst_idx = self.data_shards + p_idx;
                let row = self.parity_row(p_idx);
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
