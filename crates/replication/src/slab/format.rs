//! Binary on-disk headers, stripe geometry, and adaptive erasure profile definitions for `SlabFabric`.
#![forbid(unsafe_code)]

use contracts::slab::SlabId;
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Magic, seal_blake3_frame, verify_blake3_frame},
};

/// Maximum logical capacity of one `64 MiB` slab segment.
pub const SLAB_SEGMENT_MAX_BYTES: u32 = 64 * 1024 * 1024;

/// Target log-packed stripe size (`64 KiB`).
pub const SLAB_STRIPE_ALIGN_BYTES: usize = 64 * 1024;

/// Physical NVMe shard alignment (`4 KiB`).
pub const SLAB_SHARD_ALIGN_BYTES: usize = 4096;

/// Adaptive erasure coding profile used by a `SlabFabric` stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlabErasureProfile {
    /// `N == 1`: `1x` local slab (`k=1, m=0, q=1`).
    Single,
    /// Systematic `RS(k, m)` over `GF(2^8)` (`RS(1,1)`, `RS(2,1)`, `RS(4,2)`, `RS(8,2)`).
    Rs { data_shards: u8, parity_shards: u8 },
    /// Local Reconstruction Code `LRC(k, l, r)` (`LRC(12,2,2)`).
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

impl SlabErasureProfile {
    pub const RS_1_1: Self = Self::Rs {
        data_shards: 1,
        parity_shards: 1,
    };
    pub const RS_2_1: Self = Self::Rs {
        data_shards: 2,
        parity_shards: 1,
    };
    pub const RS_4_2: Self = Self::Rs {
        data_shards: 4,
        parity_shards: 2,
    };
    pub const RS_8_2: Self = Self::Rs {
        data_shards: 8,
        parity_shards: 2,
    };
    pub const LRC_12_2_2: Self = Self::Lrc {
        data_shards: 12,
        local_parities: 2,
        global_parities: 2,
    };

    pub const fn data_shards(self) -> usize {
        match self {
            Self::Single => 1,
            Self::Rs { data_shards, .. } | Self::Lrc { data_shards, .. } => data_shards as usize,
        }
    }

    pub const fn parity_shards(self) -> usize {
        match self {
            Self::Single => 0,
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                local_parities,
                global_parities,
                ..
            } => local_parities as usize + global_parities as usize,
        }
    }

    pub const fn total_shards(self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    /// Straggler-tolerant write quorum `q = k + f` (`f = 1` or `2`, clamped to `total_shards`).
    pub const fn write_quorum(self, fault_tolerance: usize) -> usize {
        match self {
            Self::Single => 1,
            _ => {
                let k = self.data_shards();
                let m = self.parity_shards();
                let f = if fault_tolerance == 0 {
                    1
                } else if fault_tolerance > m {
                    m
                } else {
                    fault_tolerance
                };
                let q = k + f;
                let total = self.total_shards();
                if q > total { total } else { q }
            }
        }
    }

    pub fn validate(self) -> Result<()> {
        match self {
            Self::Single => Ok(()),
            Self::Rs {
                data_shards,
                parity_shards,
            } => {
                if data_shards == 0 || parity_shards == 0 {
                    return Err(Error::InvalidArgument(
                        "SlabErasureProfile RS shards must be >= 1".into(),
                    ));
                }
                Ok(())
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                if data_shards == 0
                    || local_parities == 0
                    || global_parities == 0
                    || !data_shards.is_multiple_of(local_parities)
                {
                    return Err(Error::InvalidArgument(
                        "SlabErasureProfile LRC dimensions invalid".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn encode_fields(self, writer: &mut BinaryWriter) {
        match self {
            Self::Single => {
                writer.write_u8(0);
                writer.write_u8(1);
                writer.write_u8(0);
                writer.write_u8(0);
            }
            Self::Rs {
                data_shards,
                parity_shards,
            } => {
                writer.write_u8(1);
                writer.write_u8(data_shards);
                writer.write_u8(parity_shards);
                writer.write_u8(0);
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                writer.write_u8(2);
                writer.write_u8(data_shards);
                writer.write_u8(local_parities);
                writer.write_u8(global_parities);
            }
        }
    }

    fn decode_fields(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let tag = reader.read_u8()?;
        let a = reader.read_u8()?;
        let b = reader.read_u8()?;
        let c = reader.read_u8()?;
        let profile = match tag {
            0 if a == 1 && b == 0 && c == 0 => Self::Single,
            1 => Self::Rs {
                data_shards: a,
                parity_shards: b,
            },
            2 => Self::Lrc {
                data_shards: a,
                local_parities: b,
                global_parities: c,
            },
            _ => {
                return Err(Error::Corruption(
                    "unknown SlabErasureProfile tag in header".into(),
                ));
            }
        };
        profile
            .validate()
            .map_err(|_| Error::Corruption("invalid SlabErasureProfile dimensions".into()))?;
        Ok(profile)
    }
}

/// BLAKE3-sealed header stored at the head of each `64 MiB` slab shard file (`Magic::SlabSegmentHeader`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabSegmentHeader {
    pub version: u16,
    pub slab_id: SlabId,
    pub shard_index: u8,
    pub profile: SlabErasureProfile,
    pub epoch: u64,
    pub created_at_ms: u64,
}

impl SlabSegmentHeader {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported SlabSegmentHeader version".into(),
            ));
        }
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "SlabSegmentHeader slab_id must be nonzero".into(),
            ));
        }
        self.profile
            .validate()
            .map_err(|_| Error::Corruption("invalid SlabSegmentHeader profile".into()))?;
        if usize::from(self.shard_index) >= self.profile.total_shards() {
            return Err(Error::Corruption(
                "SlabSegmentHeader shard_index out of bounds".into(),
            ));
        }
        if self.epoch == 0 {
            return Err(Error::Corruption(
                "SlabSegmentHeader epoch must be nonzero".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = BinaryWriter::with_capacity(32);
        writer.write_u16_be(self.version);
        writer.write_u64_be(self.slab_id.0);
        writer.write_u8(self.shard_index);
        self.profile.encode_fields(&mut writer);
        writer.write_u64_be(self.epoch);
        writer.write_u64_be(self.created_at_ms);
        Ok(seal_blake3_frame(
            &Magic::SlabSegmentHeader.as_8(),
            writer.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &Magic::SlabSegmentHeader.as_8(), 31)?;
        let mut reader = BinaryReader::new(body, "SlabSegmentHeader");
        let version = reader.read_u16_be()?;
        let slab_id = SlabId(reader.read_u64_be()?);
        let shard_index = reader.read_u8()?;
        let profile = SlabErasureProfile::decode_fields(&mut reader)?;
        let epoch = reader.read_u64_be()?;
        let created_at_ms = reader.read_u64_be()?;
        reader.finish()?;
        let hdr = Self {
            version,
            slab_id,
            shard_index,
            profile,
            epoch,
            created_at_ms,
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// BLAKE3-sealed metadata frame describing one packed `64 KiB`+ EC stripe (`Magic::SlabStripeHeader`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabStripeHeader {
    pub version: u16,
    pub slab_id: SlabId,
    pub stripe_index: u32,
    pub logical_offset: u32,
    pub payload_bytes: u32,
    pub padded_stripe_bytes: u32,
    pub shard_bytes: u32,
    pub profile: SlabErasureProfile,
    pub payload_digest: [u8; 32],
}

impl SlabStripeHeader {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported SlabStripeHeader version".into(),
            ));
        }
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "SlabStripeHeader slab_id must be nonzero".into(),
            ));
        }
        self.profile
            .validate()
            .map_err(|_| Error::Corruption("invalid SlabStripeHeader profile".into()))?;
        if self.payload_bytes == 0 || self.payload_bytes > self.padded_stripe_bytes {
            return Err(Error::Corruption(
                "SlabStripeHeader payload_bytes out of bounds".into(),
            ));
        }
        if self.shard_bytes == 0
            || !usize::try_from(self.shard_bytes)
                .is_ok_and(|n| n.is_multiple_of(SLAB_SHARD_ALIGN_BYTES))
        {
            return Err(Error::Corruption(
                "SlabStripeHeader shard_bytes must be nonzero 4 KiB-aligned".into(),
            ));
        }
        let expected_padded = self
            .shard_bytes
            .checked_mul(self.profile.data_shards() as u32)
            .ok_or_else(|| {
                Error::Corruption("SlabStripeHeader padded_stripe_bytes overflow".into())
            })?;
        if self.padded_stripe_bytes != expected_padded {
            return Err(Error::Corruption(
                "SlabStripeHeader padded_stripe_bytes disagrees with shard_bytes * k".into(),
            ));
        }
        if self
            .logical_offset
            .checked_add(self.padded_stripe_bytes)
            .is_none_or(|end| end > SLAB_SEGMENT_MAX_BYTES)
        {
            return Err(Error::Corruption(
                "SlabStripeHeader range exceeds 64 MiB slab capacity".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = BinaryWriter::with_capacity(64);
        writer.write_u16_be(self.version);
        writer.write_u64_be(self.slab_id.0);
        writer.write_u32_be(self.stripe_index);
        writer.write_u32_be(self.logical_offset);
        writer.write_u32_be(self.payload_bytes);
        writer.write_u32_be(self.padded_stripe_bytes);
        writer.write_u32_be(self.shard_bytes);
        self.profile.encode_fields(&mut writer);
        writer.write_bytes(&self.payload_digest);
        Ok(seal_blake3_frame(
            &Magic::SlabStripeHeader.as_8(),
            writer.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &Magic::SlabStripeHeader.as_8(), 66)?;
        let mut reader = BinaryReader::new(body, "SlabStripeHeader");
        let version = reader.read_u16_be()?;
        let slab_id = SlabId(reader.read_u64_be()?);
        let stripe_index = reader.read_u32_be()?;
        let logical_offset = reader.read_u32_be()?;
        let payload_bytes = reader.read_u32_be()?;
        let padded_stripe_bytes = reader.read_u32_be()?;
        let shard_bytes = reader.read_u32_be()?;
        let profile = SlabErasureProfile::decode_fields(&mut reader)?;
        let payload_digest = reader.read_bytes::<32>()?;
        reader.finish()?;
        let hdr = Self {
            version,
            slab_id,
            stripe_index,
            logical_offset,
            payload_bytes,
            padded_stripe_bytes,
            shard_bytes,
            profile,
            payload_digest,
        };
        hdr.validate()?;
        Ok(hdr)
    }
}
