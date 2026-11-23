//! Explicit shard header, publication page, and checkpoint cursor encodings.
use crate::{Error, PAGE_BYTES, Result, Transaction};

pub(super) type Page = [u8; PAGE_BYTES];
const PROOF: usize = PAGE_BYTES - 32;
const MUTATION: usize = 84;
pub const MAX_MUTATION_BYTES: usize = PROOF - MUTATION;
const RECORD_MAGIC: &[u8; 8] = b"GJREC001";
const FRAMED_RECORD_MAGIC: &[u8; 8] = b"GJREC002";
pub(super) const INTAKE_BIT: u64 = 1 << 63;
pub(super) const HEADER: u64 = PAGE_BYTES as u64;

pub(super) fn lane(offset: u64) -> usize {
    usize::from(offset & INTAKE_BIT != 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    pub pool: [u8; 16],
    pub incarnation: [u8; 16],
    pub shard: u16,
    pub capacity: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cursor {
    pub sequence: u64,
    pub tails: [u64; 2],
}

impl Cursor {
    pub(super) const EMPTY: Self = Self {
        sequence: 0,
        tails: [HEADER; 2],
    };
}

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub(super) owner: u64,
    pub(super) incarnation: [u8; 16],
    pub(super) offset: u64,
    pub(super) bytes: u64,
    pub(super) payload_hash: [u8; 32],
    pub(super) framed: bool,
    pub(super) mutation: Vec<u8>,
    pub(super) cut: Cursor,
}

/// Stable payload reference for materialized COW metadata and read snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub(super) incarnation: [u8; 16],
    pub(super) offset: u64,
    pub(super) bytes: u64,
    pub(super) hash: [u8; 32],
}

/// A sequence and extent issued after publication or validated during recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedExtent {
    pub(super) owner: u64,
    pub(super) cut: Cursor,
    pub(super) extent: Extent,
}

impl ApprovedExtent {
    pub fn sequence(self) -> u64 {
        self.cut.sequence
    }

    pub fn extent(self) -> Extent {
        self.extent
    }
}

impl Extent {
    pub const ENCODED_BYTES: usize = 64;

    pub fn bytes(self) -> u64 {
        self.bytes
    }

    pub fn hash(self) -> [u8; 32] {
        self.hash
    }

    pub fn encode(self) -> [u8; Self::ENCODED_BYTES] {
        let mut bytes = [0; Self::ENCODED_BYTES];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..24].copy_from_slice(&self.offset.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.bytes.to_be_bytes());
        bytes[32..].copy_from_slice(&self.hash);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(corrupt("invalid journal extent length"));
        }
        let extent = Self {
            incarnation: bytes[..16].try_into().unwrap(),
            offset: number(bytes, 16),
            bytes: number(bytes, 24),
            hash: bytes[32..].try_into().unwrap(),
        };
        if extent.incarnation == [0; 16]
            || extent.offset < PAGE_BYTES as u64
            || extent.offset.checked_add(extent.bytes).is_none()
        {
            return Err(corrupt("invalid journal extent range"));
        }
        Ok(extent)
    }
}

impl Record {
    pub fn sequence(&self) -> u64 {
        self.cut.sequence
    }

    pub fn payload_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn is_framed(&self) -> bool {
        self.framed
    }

    pub fn mutation(&self) -> &[u8] {
        &self.mutation
    }

    pub fn extent(&self) -> Extent {
        Extent {
            incarnation: self.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            hash: self.payload_hash,
        }
    }

    pub fn approved_extent(&self) -> ApprovedExtent {
        ApprovedExtent {
            owner: self.owner,
            cut: self.cut,
            extent: self.extent(),
        }
    }
}

pub(super) fn corrupt(reason: &str) -> Error {
    Error::Corruption(reason.into())
}

fn seal<const N: usize>(mut p: [u8; N]) -> [u8; N] {
    let proof = N - 32;
    let digest = *blake3::hash(&p[..proof]).as_bytes();
    p[proof..].copy_from_slice(&digest);
    p
}

fn valid(p: &[u8], magic: &[u8; 8]) -> bool {
    let proof = p.len() - 32;
    &p[..8] == magic && blake3::hash(&p[..proof]).as_bytes() == &p[proof..]
}

fn number(p: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(p[offset..offset + 8].try_into().unwrap())
}

impl Identity {
    pub(super) fn encode(self, magic: &[u8; 8]) -> Page {
        let mut page = [0; PAGE_BYTES];
        page[..8].copy_from_slice(magic);
        page[8..24].copy_from_slice(&self.pool);
        page[24..40].copy_from_slice(&self.incarnation);
        page[40..42].copy_from_slice(&self.shard.to_be_bytes());
        page[48..56].copy_from_slice(&self.capacity.to_be_bytes());
        seal(page)
    }

    pub(super) fn decode(p: &Page, magic: &[u8; 8]) -> Result<Self> {
        if !valid(p, magic) {
            return Err(corrupt("invalid shard journal header"));
        }
        let identity = Self {
            pool: p[8..24].try_into().unwrap(),
            incarnation: p[24..40].try_into().unwrap(),
            shard: u16::from_be_bytes(p[40..42].try_into().unwrap()),
            capacity: number(p, 48),
        };
        if identity.pool == [0; 16]
            || identity.incarnation == [0; 16]
            || identity.capacity <= PAGE_BYTES as u64
            || identity.encode(magic) != *p
        {
            return Err(corrupt("noncanonical shard journal header"));
        }
        Ok(identity)
    }

    pub(super) fn read_cursor(self, bytes: Option<&[u8]>) -> Result<Cursor> {
        let bytes = bytes.ok_or_else(|| corrupt("shard checkpoint binding disappeared"))?;
        if !matches!(bytes.len(), 32 | 40) || bytes[..16] != self.incarnation {
            return Err(corrupt("shard checkpoint belongs to another journal"));
        }
        let cursor = Cursor {
            sequence: number(bytes, 16),
            tails: [
                number(bytes, 24),
                if bytes.len() == 40 {
                    number(bytes, 32)
                } else {
                    HEADER
                },
            ],
        };
        if !self.fits(cursor.tails) || (cursor.sequence == 0 && cursor != Cursor::EMPTY) {
            return Err(corrupt("invalid shard checkpoint cursor"));
        }
        Ok(cursor)
    }

    pub(super) fn checkpoint_key(self) -> [u8; 20] {
        Self::checkpoint_key_for(self.shard)
    }

    pub(super) fn checkpoint_key_for(shard: u16) -> [u8; 20] {
        let mut key = *b"\x80volume/shard-cut/\x00\x00";
        key[18..].copy_from_slice(&shard.to_be_bytes());
        key
    }

    pub(super) fn fits(self, [main, intake]: [u64; 2]) -> bool {
        main >= HEADER
            && intake >= HEADER
            && main
                .checked_add(intake - HEADER)
                .is_some_and(|end| end <= self.capacity)
    }

    pub(super) fn encode_cursor(self, cut: Cursor) -> ([u8; 40], usize) {
        let mut bytes = [0; 40];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..24].copy_from_slice(&cut.sequence.to_be_bytes());
        bytes[24..32].copy_from_slice(&cut.tails[0].to_be_bytes());
        bytes[32..40].copy_from_slice(&cut.tails[1].to_be_bytes());
        let length = if cut.tails[1] == HEADER { 32 } else { 40 };
        (bytes, length)
    }

    pub(super) fn put_cursor(self, tx: &mut Transaction<'_>, cut: Cursor) -> Result<()> {
        let (bytes, length) = self.encode_cursor(cut);
        tx.put(&self.checkpoint_key(), &bytes[..length])
    }
}

impl Record {
    pub(super) fn encode(&self) -> Page {
        self.encode_sized()
    }

    pub(super) const fn mutation_limit(bytes: usize) -> usize {
        bytes - 32 - MUTATION
    }

    pub(super) fn encode_sized<const N: usize>(&self) -> [u8; N] {
        let mut page = [0; N];
        page[..8].copy_from_slice(if self.framed {
            FRAMED_RECORD_MAGIC
        } else {
            RECORD_MAGIC
        });
        page[8..24].copy_from_slice(&self.incarnation);
        page[24..32].copy_from_slice(&self.sequence().to_be_bytes());
        page[32..40].copy_from_slice(&self.offset.to_be_bytes());
        page[40..48].copy_from_slice(&self.bytes.to_be_bytes());
        page[48..80].copy_from_slice(&self.payload_hash);
        page[80..84].copy_from_slice(&(self.mutation.len() as u32).to_be_bytes());
        page[MUTATION..MUTATION + self.mutation.len()].copy_from_slice(&self.mutation);
        seal(page)
    }

    pub(super) fn decode_sized(p: &[u8], identity: Identity, owner: u64) -> Result<Option<Self>> {
        let framed = &p[..8] == FRAMED_RECORD_MAGIC;
        if !valid(
            p,
            if framed {
                FRAMED_RECORD_MAGIC
            } else {
                RECORD_MAGIC
            },
        ) {
            return Ok(None);
        }
        if p[8..24] != identity.incarnation {
            return Err(corrupt("publication belongs to another shard"));
        }
        let size = u32::from_be_bytes(p[80..84].try_into().unwrap()) as usize;
        if size == 0 || size > Self::mutation_limit(p.len()) {
            return Err(corrupt("publication mutation exceeds page"));
        }
        let record = Self {
            owner,
            incarnation: identity.incarnation,
            offset: number(p, 32),
            bytes: number(p, 40),
            payload_hash: p[48..80].try_into().unwrap(),
            framed,
            mutation: p[MUTATION..MUTATION + size].to_vec(),
            cut: Cursor {
                sequence: number(p, 24),
                ..Cursor::EMPTY
            },
        };
        let start = record.offset & !INTAKE_BIT;
        if (framed && record.payload_hash != [0; 32])
            || (!framed && lane(record.offset) != 0)
            || record.sequence() == 0
            || start < HEADER
            || start
                .checked_add(record.bytes)
                .is_none_or(|end| end > identity.capacity)
            || p[MUTATION + size..p.len() - 32].iter().any(|&v| v != 0)
        {
            return Err(corrupt("invalid publication range or sequence"));
        }
        Ok(Some(record))
    }
}
