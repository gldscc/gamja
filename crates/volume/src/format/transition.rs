//! Replacement records occupy reserved control pages; pending/retired headers reject old readers.
use super::*;
use std::path::Path;
pub const INTENT_OFFSET: u64 = 6 * PAGE_BYTES as u64;
pub const TARGET_OFFSET: u64 = 7 * PAGE_BYTES as u64;
const MAGIC: &[u8; 8] = b"GAMJAM02";
const SOURCE_AT: usize = 138;
const MAX_SOURCE_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Phase {
    PendingTarget = 1,
    RetiredSource = 2,
    ActivatedTarget = 3,
}

impl Phase {
    fn decode(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::PendingTarget),
            2 => Ok(Self::RetiredSource),
            3 => Ok(Self::ActivatedTarget),
            _ => Err(invalid("invalid replacement record")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub source: String,
    pub original_path_hash: Option<[u8; 32]>,
    pub phase: Phase,
    pub header: DeviceHeader,
    pub nonce: [u8; 16],
    pub generation: u64,
    pub capacity: u64,
    pub tail: u64,
    pub root_digest: [u8; 32],
}
impl Record {
    pub fn encode(&self) -> [u8; PAGE_BYTES] {
        let mut p = base(MAGIC);
        put32(&mut p, 12, self.phase as u32);
        put32(&mut p, 16, self.header.id);
        p[20] = u8::from(self.header.control);
        p[21] = u8::from(self.header.replacement);
        p[22] = u8::from(self.header.banked_witnesses);
        p[23] = u8::from(self.header.packed_tree_pages);
        p[24..40].copy_from_slice(&self.header.group);
        p[40..56].copy_from_slice(&self.header.uuid);
        p[56..72].copy_from_slice(&self.nonce);
        put64(&mut p, 72, self.generation);
        put64(&mut p, 80, self.capacity);
        put64(&mut p, 88, self.tail);
        put64(&mut p, 96, self.header.initial_capacity);
        p[104..136].copy_from_slice(&self.root_digest);
        let name = self.source.as_bytes();
        p[136..138].copy_from_slice(&(name.len() as u16).to_be_bytes());
        let extension = SOURCE_AT + name.len();
        p[SOURCE_AT..extension].copy_from_slice(name);
        if let Some(anchor) = self.original_path_hash {
            p[extension..extension + anchor.len()].copy_from_slice(&anchor);
        }
        checksum(p)
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, MAGIC)?;
        let length = u16::from_be_bytes(p[136..138].try_into().unwrap()) as usize;
        if length == 0 || length > MAX_SOURCE_BYTES {
            return Err(invalid("invalid replacement source path"));
        }
        let extension = SOURCE_AT + length;
        let anchor: [u8; 32] = p[extension..extension + 32].try_into().unwrap();
        zero(&p[extension + anchor.len()..CHECKSUM_OFFSET])?;
        let r = Self {
            source: std::str::from_utf8(&p[SOURCE_AT..extension])
                .map_err(|_| invalid("non UTF8 replacement path"))?
                .into(),
            original_path_hash: (anchor != [0; 32]).then_some(anchor),
            phase: Phase::decode(get32(p, 12))?,
            header: DeviceHeader {
                group: p[24..40].try_into().unwrap(),
                uuid: p[40..56].try_into().unwrap(),
                id: get32(p, 16),
                control: p[20] == 1,
                replacement: p[21] == 1,
                banked_witnesses: p[22] == 1,
                packed_tree_pages: p[23] == 1,
                initial_capacity: get64(p, 96),
            },
            nonce: p[56..72].try_into().unwrap(),
            generation: get64(p, 72),
            capacity: get64(p, 80),
            tail: get64(p, 88),
            root_digest: p[104..136].try_into().unwrap(),
        };
        if p[20] > 1
            || p[21] > 1
            || p[22] > 1
            || p[23] > p[22]
            || r.generation == 0
            || r.nonce == [0; 16]
            || r.root_digest == [0; 32]
            || !capacity_valid(r.capacity)
            || r.tail < DATA_START
            || r.tail > r.capacity
            || !r.tail.is_multiple_of(PAGE_BYTES as u64)
        {
            return Err(invalid("invalid replacement record"));
        }
        DeviceHeader::decode(&r.header.encode())?;
        Ok(r)
    }
    pub fn same_transfer(&self, other: &Self) -> bool {
        let Self {
            source,
            original_path_hash,
            phase: _,
            header,
            nonce,
            generation,
            capacity,
            tail,
            root_digest,
        } = self;
        source == &other.source
            && original_path_hash == &other.original_path_hash
            && header == &other.header
            && nonce == &other.nonce
            && generation == &other.generation
            && capacity == &other.capacity
            && tail == &other.tail
            && root_digest == &other.root_digest
    }

    /// Match a pending target to the durable retirement proof for the same transfer.
    pub fn matches_retired_source(&self, retired: &Self) -> bool {
        self.phase == Phase::PendingTarget
            && retired.phase == Phase::RetiredSource
            && self.same_transfer(retired)
    }

    pub fn target_header(&self) -> DeviceHeader {
        let mut h = self.header.clone();
        h.replacement = true;
        h
    }

    pub(crate) fn matches_target(&self, header: &DeviceHeader, generation: u64) -> bool {
        self.generation <= generation && self.target_header() == *header
    }

    pub(crate) fn original_path_hash(&self) -> [u8; 32] {
        self.original_path_hash
            .unwrap_or_else(|| path_hash(&self.source))
    }

    pub fn matches_original_path(&self, path: &Path) -> bool {
        self.original_path_hash.is_some_and(|expected| {
            path.to_str()
                .is_some_and(|name| path_hash(name) == expected)
        })
    }
}

fn path_hash(path: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/replacement/original-path/v1\0");
    hash.update(path.as_bytes());
    *hash.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_wire_values_and_transfer_identity_are_independent() -> Result<()> {
        let capacity = minimum_capacity();
        let pending = Record {
            source: "/original/pool".into(),
            original_path_hash: None,
            phase: Phase::PendingTarget,
            header: DeviceHeader {
                group: [1; 16],
                uuid: [2; 16],
                id: 0,
                control: true,
                replacement: false,
                banked_witnesses: true,
                packed_tree_pages: false,
                initial_capacity: capacity,
            },
            nonce: [3; 16],
            generation: 11,
            capacity,
            tail: DATA_START,
            root_digest: [4; 32],
        };
        let mut record = pending.clone();
        for (phase, wire) in [
            (Phase::PendingTarget, 1),
            (Phase::RetiredSource, 2),
            (Phase::ActivatedTarget, 3),
        ] {
            record.phase = phase;
            let page = record.encode();
            assert_eq!(get32(&page, 12), wire);
            assert_eq!(Record::decode(&page)?, record);
            assert!(pending.same_transfer(&record));
            assert_eq!(
                pending.matches_retired_source(&record),
                phase == Phase::RetiredSource
            );
            assert!(!record.matches_retired_source(&pending));
        }
        record.phase = Phase::RetiredSource;
        record.source = "/original/./pool".into();
        assert!(!pending.same_transfer(&record));
        assert!(!pending.matches_retired_source(&record));

        let mut page = record.encode();
        put32(&mut page, 12, 4);
        assert!(matches!(
            Record::decode(&checksum(page)),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
