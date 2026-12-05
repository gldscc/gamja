//! SIMD-accelerated erasure coding core (`RS(k, m)` and `LRC(k, l, r)`) over
//! `GF(2^8)` with fail-closed BLAKE3 integrity verification and cache-friendly
//! 64 KiB stripe streaming for 64 MiB immutable segments.
//!
//! `unsafe` code is strictly isolated inside [`simd`]; all field math, matrix
//! solvers, codecs, and verified streaming wrappers forbid `unsafe`.

#![deny(unsafe_code)]

pub mod galois;
pub mod lrc;
pub mod rs;
pub mod simd;
mod stripe;

#[cfg(test)]
mod tests;

pub use lrc::{LocalReconstructionCode, LrcDecodePlan};
pub use model::{ChunkId, Error, Result};
pub use rs::{ReedSolomon, RsDecodePlan};

/// Common interface implemented by [`ReedSolomon`] and [`LocalReconstructionCode`].
#[forbid(unsafe_code)]
pub trait ErasureCodec {
    type DecodePlan;

    /// Number of data shards (`k`).
    fn data_shards(&self) -> usize;

    /// Total number of parity shards (`m` for RS, `l + r` for LRC).
    fn parity_shards(&self) -> usize;

    /// Total shards per stripe (`data_shards + parity_shards`).
    fn total_shards(&self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    /// Encodes `data` into caller-provided `parity` buffers without per-stripe allocations.
    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()>;

    /// Builds a reusable decode plan for the given `present` bitmap.
    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan>;

    /// Returns the sorted surviving shard indices read by `plan`.
    fn plan_shards_read(plan: &Self::DecodePlan) -> &[usize];

    /// Executes a precomputed decode plan in place without per-stripe allocations.
    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()>;

    /// One-shot reconstruction of all `!present[i]` shards in place.
    fn reconstruct<S: AsMut<[u8]>>(
        &self,
        shards: &mut [S],
        present: &[bool],
    ) -> Result<Vec<usize>> {
        let plan = self.plan_reconstruct(present)?;
        self.reconstruct_with_plan(&plan, shards)?;
        Ok(Self::plan_shards_read(&plan).to_vec())
    }
}

#[forbid(unsafe_code)]
impl ErasureCodec for ReedSolomon {
    type DecodePlan = RsDecodePlan;

    fn data_shards(&self) -> usize {
        self.data_shards()
    }

    fn parity_shards(&self) -> usize {
        self.parity_shards()
    }

    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()> {
        ReedSolomon::encode(self, data, parity)
    }

    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan> {
        ReedSolomon::plan_reconstruct(self, present)
    }

    fn plan_shards_read(plan: &Self::DecodePlan) -> &[usize] {
        plan.shards_read()
    }

    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        ReedSolomon::reconstruct_with_plan(self, plan, shards)
    }
}

#[forbid(unsafe_code)]
impl ErasureCodec for LocalReconstructionCode {
    type DecodePlan = LrcDecodePlan;

    fn data_shards(&self) -> usize {
        self.data_shards()
    }

    fn parity_shards(&self) -> usize {
        self.parity_shards()
    }

    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()> {
        LocalReconstructionCode::encode(self, data, parity)
    }

    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan> {
        LocalReconstructionCode::plan_reconstruct(self, present)
    }

    fn plan_shards_read(plan: &Self::DecodePlan) -> &[usize] {
        plan.shards_read()
    }

    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        LocalReconstructionCode::reconstruct_with_plan(self, plan, shards)
    }
}

/// Summary returned by [`reconstruct_verified`] and [`LocalReconstructionCode::reconstruct_local_verified`].
#[forbid(unsafe_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Shards marked present that failed BLAKE3 verification and were demoted to
    /// erasures and self-healed.
    pub corrupted_shards: Vec<usize>,
    /// All shards reconstructed during recovery (originally missing plus detected
    /// corrupted), sorted ascending.
    pub reconstructed_shards: Vec<usize>,
    /// Surviving verified shards read during reconstruction, sorted ascending.
    pub shards_read: Vec<usize>,
}

/// Incremental per-shard BLAKE3 hasher for streaming 64 MiB immutable segments
/// in [`model::STRIPE_CHUNK_BYTES`] slices.
#[forbid(unsafe_code)]
#[derive(Debug, Clone)]
pub struct ShardHasher {
    hashers: Vec<blake3::Hasher>,
}

#[forbid(unsafe_code)]
impl ShardHasher {
    /// Creates an incremental hasher tracking `total_shards` independent shards.
    pub fn new(total_shards: usize) -> Result<Self> {
        if total_shards == 0 {
            return Err(Error::InvalidArgument(
                "ShardHasher total_shards must be >= 1".into(),
            ));
        }
        Ok(Self {
            hashers: vec![blake3::Hasher::new(); total_shards],
        })
    }

    /// Number of tracked shards.
    pub fn total_shards(&self) -> usize {
        self.hashers.len()
    }

    /// Feeds a chunk into a single shard's hasher.
    pub fn update_shard(&mut self, shard_idx: usize, chunk: &[u8]) -> Result<()> {
        let Some(hasher) = self.hashers.get_mut(shard_idx) else {
            return Err(Error::InvalidArgument("shard index out of bounds".into()));
        };
        hasher.update(chunk);
        Ok(())
    }

    /// Feeds one stripe chunk across all shards (`0..total_shards`).
    pub fn update_stripe<S: AsRef<[u8]>>(&mut self, shards: &[S]) -> Result<()> {
        if shards.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "ShardHasher shard count mismatch".into(),
            ));
        }
        for (hasher, shard) in self.hashers.iter_mut().zip(shards.iter()) {
            hasher.update(shard.as_ref());
        }
        Ok(())
    }

    /// Feeds one stripe chunk split into `data` (`0..k`) and `parity` (`k..total_shards`).
    pub fn update_data_and_parity<D: AsRef<[u8]>, P: AsRef<[u8]>>(
        &mut self,
        data: &[D],
        parity: &[P],
    ) -> Result<()> {
        if data.len() + parity.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "ShardHasher data + parity count mismatch".into(),
            ));
        }
        for (hasher, shard) in self.hashers.iter_mut().zip(
            data.iter()
                .map(AsRef::as_ref)
                .chain(parity.iter().map(AsRef::as_ref)),
        ) {
            hasher.update(shard);
        }
        Ok(())
    }

    /// Feeds one stripe chunk for shards where `present[i]` is true.
    pub fn update_present<S: AsRef<[u8]>>(&mut self, shards: &[S], present: &[bool]) -> Result<()> {
        if shards.len() != self.hashers.len() || present.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "ShardHasher present slice length mismatch".into(),
            ));
        }
        for ((hasher, shard), &is_present) in self
            .hashers
            .iter_mut()
            .zip(shards.iter())
            .zip(present.iter())
        {
            if is_present {
                hasher.update(shard.as_ref());
            }
        }
        Ok(())
    }

    /// Returns the current BLAKE3 digest for a single shard without resetting state.
    pub fn shard_hash(&self, shard_idx: usize) -> Result<ChunkId> {
        let Some(hasher) = self.hashers.get(shard_idx) else {
            return Err(Error::InvalidArgument("shard index out of bounds".into()));
        };
        Ok(ChunkId(*hasher.finalize().as_bytes()))
    }

    /// Finalizes all shard hashes without consuming the hasher.
    pub fn finalize(&self) -> Vec<ChunkId> {
        self.hashers
            .iter()
            .map(|h| ChunkId(*h.finalize().as_bytes()))
            .collect()
    }

    /// Verifies all shards match `expected`, failing closed with [`Error::Corruption`].
    pub fn verify(&self, expected: &[ChunkId]) -> Result<()> {
        if expected.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "expected hash count mismatch".into(),
            ));
        }
        for (idx, (hasher, &want)) in self.hashers.iter().zip(expected.iter()).enumerate() {
            let actual = ChunkId(*hasher.finalize().as_bytes());
            if actual != want {
                return Err(Error::Corruption(
                    format!("shard {idx} failed BLAKE3 verification").into(),
                ));
            }
        }
        Ok(())
    }

    /// Checks every shard marked `present[i]` against `expected` and returns the
    /// sorted list of shard indices whose BLAKE3 digest did not match.
    pub fn detect_corrupted(&self, expected: &[ChunkId], present: &[bool]) -> Result<Vec<usize>> {
        if expected.len() != self.hashers.len() || present.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "expected hashes or present bitmap length mismatch".into(),
            ));
        }
        let mut corrupted = Vec::new();
        for (idx, ((hasher, &want), &is_present)) in self
            .hashers
            .iter()
            .zip(expected.iter())
            .zip(present.iter())
            .enumerate()
        {
            if is_present && ChunkId(*hasher.finalize().as_bytes()) != want {
                corrupted.push(idx);
            }
        }
        Ok(corrupted)
    }

    /// Verifies a specific subset of shard indices against `expected`, failing closed
    /// with [`Error::Corruption`] on the first mismatch.
    pub fn verify_subset(&self, expected: &[ChunkId], indices: &[usize]) -> Result<()> {
        if expected.len() != self.hashers.len() {
            return Err(Error::InvalidArgument(
                "expected hash count mismatch".into(),
            ));
        }
        for &idx in indices {
            let actual = self.shard_hash(idx)?;
            if actual != expected[idx] {
                return Err(Error::Corruption(
                    format!("reconstructed shard {idx} failed BLAKE3 verification").into(),
                ));
            }
        }
        Ok(())
    }

    /// Resets all underlying hashers for reuse without reallocating.
    pub fn reset(&mut self) {
        for hasher in &mut self.hashers {
            hasher.reset();
        }
    }
}

/// Encodes `data` into `parity` using `codec` and returns the BLAKE3 [`ChunkId`]
/// for every shard (`data` followed by `parity`).
#[forbid(unsafe_code)]
pub fn encode_verified<C: ErasureCodec, D: AsRef<[u8]>, P: AsMut<[u8]>>(
    codec: &C,
    data: &[D],
    parity: &mut [P],
) -> Result<Vec<ChunkId>> {
    codec.encode(data, parity)?;
    let mut hashes = Vec::with_capacity(codec.total_shards());
    for d in data {
        hashes.push(ChunkId::from_bytes(d.as_ref()));
    }
    for p in parity.iter_mut() {
        hashes.push(ChunkId::from_bytes(p.as_mut()));
    }
    Ok(hashes)
}

/// Fail-closed verified reconstruction:
/// 1. Verifies the BLAKE3 digest of every shard marked `present[i]` BEFORE trusting it.
///    Any corrupted shard is demoted to an erasure (`corrupted_shards`) and rebuilt.
/// 2. Reconstructs all missing and corrupted shards in place.
/// 3. Verifies the BLAKE3 digest of every reconstructed shard before returning
///    `Ok(RecoveryReport)`.
#[forbid(unsafe_code)]
pub fn reconstruct_verified<C: ErasureCodec, S: AsMut<[u8]>>(
    codec: &C,
    shards: &mut [S],
    present: &[bool],
    expected_hashes: &[ChunkId],
) -> Result<RecoveryReport> {
    let total = codec.total_shards();
    if shards.len() != total {
        return Err(Error::InvalidArgument("shard buffer count mismatch".into()));
    }
    if present.len() != total {
        return Err(Error::InvalidArgument(
            "presence bitmap length mismatch".into(),
        ));
    }
    if expected_hashes.len() != total {
        return Err(Error::InvalidArgument(
            "expected hash count mismatch".into(),
        ));
    }

    let shard_len = shards[0].as_mut().len();
    if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
        return Err(Error::InvalidArgument(
            "all shards must have equal length".into(),
        ));
    }

    // Step 1: Verify all present shards BEFORE trusting them.
    let mut effective_present = present.to_vec();
    let mut corrupted_shards = Vec::new();
    for (idx, (shard, &expected)) in shards.iter_mut().zip(expected_hashes.iter()).enumerate() {
        if effective_present[idx] && ChunkId::from_bytes(shard.as_mut()) != expected {
            effective_present[idx] = false;
            corrupted_shards.push(idx);
        }
    }

    let reconstructed_shards: Vec<usize> = (0..total).filter(|&i| !effective_present[i]).collect();
    if reconstructed_shards.is_empty() {
        return Ok(RecoveryReport {
            corrupted_shards,
            reconstructed_shards,
            shards_read: Vec::new(),
        });
    }

    // Step 2: Plan and reconstruct all missing + demoted-corrupted shards.
    let plan = codec.plan_reconstruct(&effective_present)?;
    codec.reconstruct_with_plan(&plan, shards)?;

    // Step 3: Verify BLAKE3 of every reconstructed shard before returning Ok.
    for &idx in &reconstructed_shards {
        let actual = ChunkId::from_bytes(shards[idx].as_mut());
        if actual != expected_hashes[idx] {
            return Err(Error::Corruption(
                format!("reconstructed shard {idx} failed BLAKE3 verification").into(),
            ));
        }
    }

    Ok(RecoveryReport {
        corrupted_shards,
        reconstructed_shards,
        shards_read: C::plan_shards_read(&plan).to_vec(),
    })
}
