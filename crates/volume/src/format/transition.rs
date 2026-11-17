//! Replacement records occupy reserved control pages; pending/retired headers reject old readers.
use super::*;
pub const INTENT_OFFSET: u64 = 6 * PAGE_BYTES as u64;
pub const TARGET_OFFSET: u64 = 7 * PAGE_BYTES as u64;
const MAGIC: &[u8; 8] = b"GAMJAM02";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub source: String,
    pub phase: u32, // 1 pending, 2 retired source, 3 activated target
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
        put32(&mut p, 12, self.phase);
        put32(&mut p, 16, self.header.id);
        p[20] = u8::from(self.header.control);
        p[21] = u8::from(self.header.replacement);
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
        p[138..138 + name.len()].copy_from_slice(name);
        checksum(p)
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, MAGIC)?;
        zero(&p[22..24])?;
        let length = u16::from_be_bytes(p[136..138].try_into().unwrap()) as usize;
        if length == 0 || length > 2048 {
            return Err(invalid("invalid replacement source path"));
        }
        zero(&p[138 + length..CHECKSUM_OFFSET])?;
        let r = Self {
            source: std::str::from_utf8(&p[138..138 + length])
                .map_err(|_| invalid("non UTF8 replacement path"))?
                .into(),
            phase: get32(p, 12),
            header: DeviceHeader {
                group: p[24..40].try_into().unwrap(),
                uuid: p[40..56].try_into().unwrap(),
                id: get32(p, 16),
                control: p[20] == 1,
                replacement: p[21] == 1,
                initial_capacity: get64(p, 96),
            },
            nonce: p[56..72].try_into().unwrap(),
            generation: get64(p, 72),
            capacity: get64(p, 80),
            tail: get64(p, 88),
            root_digest: p[104..136].try_into().unwrap(),
        };
        if !(1..=3).contains(&r.phase)
            || p[20] > 1
            || p[21] > 1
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
        let mut a = self.clone();
        let mut b = other.clone();
        a.phase = 1;
        b.phase = 1;
        a == b
    }
    pub fn target_header(&self) -> DeviceHeader {
        let mut h = self.header.clone();
        h.replacement = true;
        h
    }
}
