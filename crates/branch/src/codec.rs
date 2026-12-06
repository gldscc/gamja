#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for `GJBR01` BLAKE3-sealed [`BranchRef`] binary frames
//! and [`State`] persistence encoding.

use contracts::branch::{
    BranchId, BranchRef, BranchScope, BranchStatus, MAX_BRANCH_ID_BYTES, MAX_BRANCH_SCOPE_BYTES,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Endian, Magic, seal_blake3_frame_with, verify_blake3_frame,
    },
};

/// Canonical magic header for BLAKE3-sealed [`BranchRef`] catalog entries.
pub const REF_MAGIC: &[u8; 6] = &Magic::BranchRef.as_6();
/// Current binary wire format version for `GJBR01` frames.
pub const REF_VERSION: u16 = 1;
const BRANCH_REF_MIN_BODY_BYTES: usize = 2 + 2 + 1 + 1 + 2 + 8 * 4 + 1;

/// Encodes a [`BranchRef`] into the canonical `GJBR01` BLAKE3-sealed binary frame.
pub fn encode_ref(meta: &BranchRef) -> Result<Vec<u8>> {
    meta.scope.validate()?;
    seal_blake3_frame_with(REF_MAGIC, 96, |out| {
        let mut w = BinaryWriter::from_vec(std::mem::take(out));
        let res = (|| -> Result<()> {
            w.write_u16_be(REF_VERSION);
            w.write_str_u16(
                meta.branch_id.as_str(),
                MAX_BRANCH_ID_BYTES,
                "branch_id",
                Endian::Big,
            )?;
            w.write_opt_str_u16(
                meta.parent_branch.as_ref().map(BranchId::as_str),
                MAX_BRANCH_ID_BYTES,
                "parent_branch",
                Endian::Big,
            )?;
            let scope_tag = match &meta.scope {
                BranchScope::Bucket(_) => 0u8,
                BranchScope::Table(_) => 1u8,
                BranchScope::Volume(_) => 2u8,
                BranchScope::Namespace(_) => 3u8,
            };
            w.write_u8(scope_tag);
            w.write_str_u16(
                meta.scope.target(),
                MAX_BRANCH_SCOPE_BYTES,
                "branch_scope",
                Endian::Big,
            )?;
            w.write_u64_be(meta.base_generation);
            w.write_u64_be(meta.base_timestamp_ms);
            w.write_u64_be(meta.created_at_ms);
            w.write_u64_be(meta.overlay_key_count);
            w.write_u8(match meta.status {
                BranchStatus::Active => 0,
                BranchStatus::Merged => 1,
                BranchStatus::Deleted => 2,
            });
            Ok(())
        })();
        *out = w.into_bytes();
        res
    })
}

/// Decodes and BLAKE3-verifies a `GJBR01` [`BranchRef`] frame (hard-cut: rejects legacy JSON).
pub fn decode_ref(bytes: &[u8]) -> Result<BranchRef> {
    let body = verify_blake3_frame(bytes, REF_MAGIC, BRANCH_REF_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "BranchRef");
    let version = r.read_u16_be()?;
    if version != REF_VERSION {
        return Err(Error::Corruption(
            format!("corrupt BranchRef: unsupported version {version}").into(),
        ));
    }
    let branch_id_str = r.read_str_u16(MAX_BRANCH_ID_BYTES, "branch_id", Endian::Big)?;
    let branch_id = BranchId::parse(branch_id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in BranchRef frame".into()))?;
    let parent_branch = r
        .read_opt_str_u16(MAX_BRANCH_ID_BYTES, "parent_branch", Endian::Big)?
        .map(|s| {
            BranchId::parse(s)
                .map_err(|_| Error::Corruption("invalid parent_branch in BranchRef frame".into()))
        })
        .transpose()?;
    let scope_tag = r.read_u8()?;
    let target = r
        .read_str_u16(MAX_BRANCH_SCOPE_BYTES, "branch_scope", Endian::Big)?
        .to_owned();
    let scope = match scope_tag {
        0 => BranchScope::Bucket(target),
        1 => BranchScope::Table(target),
        2 => BranchScope::Volume(target),
        3 => BranchScope::Namespace(target),
        other => {
            return Err(Error::Corruption(
                format!("corrupt BranchRef: unknown scope tag {other}").into(),
            ));
        }
    };
    scope
        .validate()
        .map_err(|_| Error::Corruption("invalid scope in BranchRef frame".into()))?;
    let base_generation = r.read_u64_be()?;
    let base_timestamp_ms = r.read_u64_be()?;
    let created_at_ms = r.read_u64_be()?;
    let overlay_key_count = r.read_u64_be()?;
    let status = match r.read_u8()? {
        0 => BranchStatus::Active,
        1 => BranchStatus::Merged,
        2 => BranchStatus::Deleted,
        other => {
            return Err(Error::Corruption(
                format!("corrupt BranchRef: unknown status tag {other}").into(),
            ));
        }
    };
    r.finish()?;
    Ok(BranchRef {
        branch_id,
        parent_branch,
        scope,
        base_generation,
        base_timestamp_ms,
        created_at_ms,
        overlay_key_count,
        status,
    })
}

/// Fixed-width 24-byte per-branch lineage/mutation generation counters stored at `\x82branch_state/<id>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub base_main_write_gen: u64,
    pub base_target_overlay_gen: u64,
    pub last_overlay_gen: u64,
}

impl State {
    /// Fixed serialized byte width of [`State`].
    pub const ENCODED_BYTES: usize = 24;

    /// Encode into 24 big-endian bytes.
    pub fn encode(self) -> [u8; Self::ENCODED_BYTES] {
        let mut buf = [0u8; Self::ENCODED_BYTES];
        buf[..8].copy_from_slice(&self.base_main_write_gen.to_be_bytes());
        buf[8..16].copy_from_slice(&self.base_target_overlay_gen.to_be_bytes());
        buf[16..].copy_from_slice(&self.last_overlay_gen.to_be_bytes());
        buf
    }

    /// Decode from 24 big-endian bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(Error::Corruption("invalid branch internal state".into()));
        }
        Ok(Self {
            base_main_write_gen: model::binary::read_u64_be(&bytes[..8])?,
            base_target_overlay_gen: model::binary::read_u64_be(&bytes[8..16])?,
            last_overlay_gen: model::binary::read_u64_be(&bytes[16..])?,
        })
    }

    /// Decode an optional [`State`] stored on a `\x82branch_pin/` record.
    ///
    /// Callers storing only an 8-byte `base_generation` pin marker decode as `Ok(None)`.
    pub fn decode_pin(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() == size_of::<u64>() {
            let _ = model::binary::read_u64_be(bytes)?;
            return Ok(None);
        }
        Self::decode(bytes).map(Some)
    }
}
