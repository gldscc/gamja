//! Decode planning for [`LocalReconstructionCode`].

#![forbid(unsafe_code)]

use model::{Error, Result};

use super::LocalReconstructionCode;
use crate::galois::{gf_mul, select_and_invert_rows};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalXorStep {
    pub(super) target: usize,
    pub(super) sources: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MatrixStep {
    pub(super) targets: Vec<usize>,
    pub(super) sources: Vec<usize>,
    /// Row-major `targets.len() x sources.len()` decode coefficients.
    pub(super) coeffs: Vec<u8>,
}

/// Reusable, zero-allocation-per-stripe decoding plan for [`LocalReconstructionCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LrcDecodePlan {
    data_shards: usize,
    local_parities: usize,
    global_parities: usize,
    pub(super) local_data_steps: Vec<LocalXorStep>,
    pub(super) matrix_step: Option<MatrixStep>,
    pub(super) missing_local_steps: Vec<LocalXorStep>,
    pub(super) missing_global: Vec<usize>,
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

    pub(super) fn matches_codec(
        &self,
        data_shards: usize,
        local_parities: usize,
        global_parities: usize,
    ) -> bool {
        self.data_shards == data_shards
            && self.local_parities == local_parities
            && self.global_parities == global_parities
    }

    pub(super) fn is_noop(&self) -> bool {
        self.local_data_steps.is_empty()
            && self.matrix_step.is_none()
            && self.missing_local_steps.is_empty()
            && self.missing_global.is_empty()
    }
}

impl LocalReconstructionCode {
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
}
