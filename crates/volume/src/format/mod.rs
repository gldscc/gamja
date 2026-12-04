//! Offset-based on-device records. No Rust struct memory layout is persisted.
use crate::{Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES};
use model::binary::Magic;

pub mod transition;

pub const MAX_DEVICES: usize = 32;
pub(crate) const JOURNAL_DEVICE_SLOTS: usize = 6;
pub(crate) const FIRST_JOURNAL_DEVICE: u32 = u32::MAX - (JOURNAL_DEVICE_SLOTS as u32 - 1);
pub const DATA_START: u64 = 512 * 1024;
/// Format capacity limit: one bit per segment in a fixed reserved control bank.
pub const MAX_SEGMENTS: u64 = 1 << 20;
pub const BANK_PAGES: usize = 33;
pub const BANK_START: u64 = 64 * 1024;
pub const BANK_BYTES: u64 = BANK_PAGES as u64 * PAGE_BYTES as u64;
pub const ROOT_OFFSETS: [u64; 2] = [2 * PAGE_BYTES as u64, 3 * PAGE_BYTES as u64];
pub const WITNESS_BANKS: [[u64; 2]; 2] = [
    [4 * PAGE_BYTES as u64, 5 * PAGE_BYTES as u64],
    [8 * PAGE_BYTES as u64, 9 * PAGE_BYTES as u64],
];
pub const ACTIVATION_OFFSET: u64 = PAGE_BYTES as u64;
pub const CHECKSUM_OFFSET: usize = PAGE_BYTES - 32;
pub(crate) const FORMAT_VERSION: u32 = 1;
const DEVICE_MAGIC: &[u8; 8] = &Magic::VolumeDevice.as_8();
const ROOT_MAGIC: &[u8; 8] = &Magic::VolumeRoot.as_8();
const WITNESS_MAGIC: &[u8; 8] = &Magic::VolumeWitness.as_8();
const ACTIVE_MAGIC: &[u8; 8] = &Magic::VolumeActive.as_8();
const SEGMENT_MAGIC: &[u8; 8] = &Magic::VolumeSegment.as_8();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceHeader {
    pub group: [u8; 16],
    pub uuid: [u8; 16],
    pub id: u32,
    pub control: bool,
    pub replacement: bool,
    pub initial_capacity: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub segment: u64,
    pub used: u32,
    pub generation: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: u32,
    pub uuid: [u8; 16],
    pub capacity: u64,
    pub tail: u64,
    pub bank: u8,
    pub bank_digest: [u8; 32],
    pub free_cursor: u64,
    pub data: Option<Cursor>,
    pub metadata: Option<Cursor>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub group: [u8; 16],
    pub control: [u8; 16],
    pub generation: u64,
    pub next_device: u32,
    pub app_root: Option<Address>,
    pub members: Vec<Member>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub group: [u8; 16],
    pub generation: u64,
    pub digest: [u8; 32],
}

pub fn minimum_capacity() -> u64 {
    DATA_START + 2 * PAGE_BYTES as u64
}
pub fn capacity_valid(capacity: u64) -> bool {
    capacity >= minimum_capacity()
        && capacity <= DATA_START + MAX_SEGMENTS * SEGMENT_BYTES
        && capacity.is_multiple_of(PAGE_BYTES as u64)
}
fn put32(page: &mut [u8; PAGE_BYTES], at: usize, n: u32) {
    page[at..at + 4].copy_from_slice(&n.to_be_bytes());
}
fn put64(page: &mut [u8; PAGE_BYTES], at: usize, n: u64) {
    page[at..at + 8].copy_from_slice(&n.to_be_bytes());
}
fn get32(page: &[u8; PAGE_BYTES], at: usize) -> Result<u32> {
    model::binary::read_u32_be(&page[at..at + 4])
}
fn get64(page: &[u8; PAGE_BYTES], at: usize) -> Result<u64> {
    model::binary::read_u64_be(&page[at..at + 8])
}
fn checksum(mut page: [u8; PAGE_BYTES]) -> [u8; PAGE_BYTES] {
    let digest = blake3::hash(&page[..CHECKSUM_OFFSET]);
    page[CHECKSUM_OFFSET..].copy_from_slice(digest.as_bytes());
    page
}
fn base(magic: &[u8; 8]) -> [u8; PAGE_BYTES] {
    let mut page = [0; PAGE_BYTES];
    page[..8].copy_from_slice(magic);
    put32(&mut page, 8, FORMAT_VERSION);
    page
}
fn verify(page: &[u8; PAGE_BYTES], magic: &[u8; 8]) -> Result<()> {
    if &page[..8] != magic || get32(page, 8)? != FORMAT_VERSION {
        return Err(Error::corruption("unknown device record format"));
    }
    if blake3::hash(&page[..CHECKSUM_OFFSET]).as_bytes() != &page[CHECKSUM_OFFSET..] {
        return Err(Error::corruption("device record checksum mismatch"));
    }
    Ok(())
}
fn zero(bytes: &[u8]) -> Result<()> {
    if bytes.iter().any(|b| *b != 0) {
        Err(Error::corruption("nonzero reserved device record field"))
    } else {
        Ok(())
    }
}

impl DeviceHeader {
    pub fn encode(&self) -> [u8; PAGE_BYTES] {
        let mut p = base(DEVICE_MAGIC);
        put32(&mut p, 12, PAGE_BYTES as u32);
        put64(&mut p, 16, SEGMENT_BYTES);
        p[24..40].copy_from_slice(&self.group);
        p[40..56].copy_from_slice(&self.uuid);
        put32(&mut p, 56, self.id);
        p[60] = u8::from(self.control);
        p[61] = u8::from(self.replacement);
        put64(&mut p, 64, DATA_START);
        put64(&mut p, 72, self.initial_capacity);
        checksum(p)
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, DEVICE_MAGIC)?;
        if get32(p, 12)? != PAGE_BYTES as u32
            || get64(p, 16)? != SEGMENT_BYTES
            || get64(p, 64)? != DATA_START
            || p[60] > 1
            || !capacity_valid(get64(p, 72)?)
        {
            return Err(Error::corruption("unsupported device geometry"));
        }
        if p[61] > 1 {
            return Err(Error::corruption("unsupported device feature"));
        }
        zero(&p[62..64])?;
        zero(&p[80..CHECKSUM_OFFSET])?;
        let h = Self {
            group: model::binary::read_bytes(&p[24..40])?,
            uuid: model::binary::read_bytes(&p[40..56])?,
            id: get32(p, 56)?,
            control: p[60] == 1,
            replacement: p[61] == 1,
            initial_capacity: get64(p, 72)?,
        };
        if h.group == [0; 16]
            || h.uuid == [0; 16]
            || h.id >= FIRST_JOURNAL_DEVICE
            || (h.control && h.id != 0)
        {
            return Err(Error::corruption("invalid device identity"));
        }
        Ok(h)
    }
}

impl Root {
    pub fn encode(&self) -> Result<[u8; PAGE_BYTES]> {
        self.validate()?;
        let mut p = base(ROOT_MAGIC);
        put32(&mut p, 12, PAGE_BYTES as u32);
        p[16..32].copy_from_slice(&self.group);
        p[32..48].copy_from_slice(&self.control);
        put64(&mut p, 48, self.generation);
        let member_count =
            model::binary::checked_u32_len(self.members.len(), "volume_root_members")?;
        put32(&mut p, 56, member_count);
        put32(&mut p, 60, self.next_device);
        if let Some(root) = self.app_root {
            put32(&mut p, 64, 1);
            p[68..68 + Address::ENCODED_BYTES].copy_from_slice(&root.encode());
        }
        put64(&mut p, 96, SEGMENT_BYTES);
        put64(&mut p, 104, DATA_START);
        for (i, m) in self.members.iter().enumerate() {
            let at = 224 + i * 120;
            put32(&mut p, at, m.id);
            p[at + 4] = m.bank;
            p[at + 8..at + 24].copy_from_slice(&m.uuid);
            put64(&mut p, at + 24, m.capacity);
            put64(&mut p, at + 32, m.tail);
            p[at + 40..at + 72].copy_from_slice(&m.bank_digest);
            encode_cursor(&mut p, at + 72, m.data.as_ref());
            encode_cursor(&mut p, at + 92, m.metadata.as_ref());
            put64(&mut p, at + 112, m.free_cursor);
        }
        Ok(checksum(p))
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, ROOT_MAGIC)?;
        if get32(p, 12)? != PAGE_BYTES as u32
            || get64(p, 96)? != SEGMENT_BYTES
            || get64(p, 104)? != DATA_START
        {
            return Err(Error::corruption("unsupported root geometry"));
        }
        let count = get32(p, 56)? as usize;
        if count == 0 || count > MAX_DEVICES {
            return Err(Error::corruption("invalid device membership count"));
        }
        zero(&p[68 + Address::ENCODED_BYTES..96])?;
        let app_root = match get32(p, 64)? {
            0 => {
                zero(&p[68..96])?;
                None
            }
            1 => Some(Address::decode(&p[68..68 + Address::ENCODED_BYTES])?),
            _ => return Err(Error::corruption("invalid app-root tag")),
        };
        zero(&p[112..224])?;
        let mut members = Vec::with_capacity(count);
        for i in 0..count {
            let at = 224 + i * 120;
            zero(&p[at + 5..at + 8])?;
            members.push(Member {
                id: get32(p, at)?,
                uuid: model::binary::read_bytes(&p[at + 8..at + 24])?,
                capacity: get64(p, at + 24)?,
                tail: get64(p, at + 32)?,
                bank: p[at + 4],
                bank_digest: model::binary::read_bytes(&p[at + 40..at + 72])?,
                data: decode_cursor(p, at + 72)?,
                metadata: decode_cursor(p, at + 92)?,
                free_cursor: get64(p, at + 112)?,
            });
        }
        zero(&p[224 + count * 120..CHECKSUM_OFFSET])?;
        let root = Self {
            group: model::binary::read_bytes(&p[16..32])?,
            control: model::binary::read_bytes(&p[32..48])?,
            generation: get64(p, 48)?,
            next_device: get32(p, 60)?,
            app_root,
            members,
        };
        root.validate()?;
        Ok(root)
    }
    pub fn validate(&self) -> Result<()> {
        if self.generation == 0
            || self.group == [0; 16]
            || self.control == [0; 16]
            || self.members.is_empty()
            || self.members.len() > MAX_DEVICES
            || self.next_device > FIRST_JOURNAL_DEVICE
        {
            return Err(Error::corruption("invalid volume root"));
        }
        let mut previous = None;
        for (i, m) in self.members.iter().enumerate() {
            if !capacity_valid(m.capacity)
                || m.tail < DATA_START
                || m.tail > m.capacity
                || m.tail % PAGE_BYTES as u64 != 0
                || m.bank > 1
                || m.free_cursor > MAX_SEGMENTS
                || m.free_cursor > (m.tail.saturating_sub(DATA_START)).div_ceil(SEGMENT_BYTES)
                || m.bank_digest == [0; 32]
                || m.uuid == [0; 16]
                || m.id >= self.next_device
                || previous.is_some_and(|id| m.id <= id)
                || self.members[..i].iter().any(|other| other.uuid == m.uuid)
            {
                return Err(Error::corruption("invalid member descriptor"));
            }
            for cursor in [m.data.as_ref(), m.metadata.as_ref()].into_iter().flatten() {
                let base = DATA_START
                    .checked_add(
                        cursor
                            .segment
                            .checked_mul(SEGMENT_BYTES)
                            .ok_or_else(|| Error::corruption("cursor overflow"))?,
                    )
                    .ok_or_else(|| Error::corruption("cursor overflow"))?;
                if cursor.generation == 0
                    || cursor.generation > self.generation
                    || cursor.used < PAGE_BYTES as u32
                    || cursor.used as u64 > SEGMENT_BYTES
                    || !(cursor.used as usize).is_multiple_of(PAGE_BYTES)
                    || base
                        .checked_add(cursor.used as u64)
                        .is_none_or(|end| end > m.tail || end > m.capacity)
                {
                    return Err(Error::corruption("invalid append cursor"));
                }
            }
            if m.data
                .as_ref()
                .zip(m.metadata.as_ref())
                .is_some_and(|(a, b)| a.segment == b.segment)
            {
                return Err(Error::corruption("overlapping append cursors"));
            }
            previous = Some(m.id);
        }
        if self.members[0].id != 0 || self.members[0].uuid != self.control {
            return Err(Error::corruption("control device is not member zero"));
        }
        if let Some(root) = self.app_root {
            if root.generation == 0
                || root.generation > self.generation
                || root.offset as u64 >= SEGMENT_BYTES
                || !(root.offset as usize).is_multiple_of(PAGE_BYTES)
                || root.offset < PAGE_BYTES as u32
            {
                return Err(Error::corruption("invalid application root address"));
            }
            let member = self
                .members
                .iter()
                .find(|m| m.id == root.device)
                .ok_or_else(|| Error::corruption("application root device missing"))?;
            let end = physical(root)?
                .checked_add(PAGE_BYTES as u64)
                .ok_or_else(|| Error::corruption("application root range overflow"))?;
            for cursor in [member.data.as_ref(), member.metadata.as_ref()]
                .into_iter()
                .flatten()
            {
                if cursor.segment == root.segment
                    && (cursor.generation != root.generation
                        || root.offset as u64 + PAGE_BYTES as u64 > cursor.used as u64)
                {
                    return Err(Error::corruption("application root exceeds append cursor"));
                }
            }
            if end > member.tail || end > member.capacity {
                return Err(Error::corruption(
                    "application root outside committed allocation",
                ));
            }
        }
        Ok(())
    }
}
impl Witness {
    pub(crate) fn for_root(root: &Root, page: &[u8; PAGE_BYTES]) -> Self {
        Self {
            group: root.group,
            generation: root.generation,
            digest: *blake3::hash(page).as_bytes(),
        }
    }

    pub fn encode(&self) -> [u8; PAGE_BYTES] {
        let mut p = base(WITNESS_MAGIC);
        p[16..32].copy_from_slice(&self.group);
        put64(&mut p, 32, self.generation);
        p[40..72].copy_from_slice(&self.digest);
        checksum(p)
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, WITNESS_MAGIC)?;
        zero(&p[12..16])?;
        zero(&p[72..CHECKSUM_OFFSET])?;
        let result = Self {
            group: model::binary::read_bytes(&p[16..32])?,
            generation: get64(p, 32)?,
            digest: model::binary::read_bytes(&p[40..72])?,
        };
        if result.generation == 0 || result.group == [0; 16] {
            return Err(Error::corruption("invalid commit witness"));
        }
        Ok(result)
    }
}

pub fn activation(header: &DeviceHeader) -> [u8; PAGE_BYTES] {
    let mut p = base(ACTIVE_MAGIC);
    p[16..32].copy_from_slice(&header.group);
    p[32..48].copy_from_slice(&header.uuid);
    put32(&mut p, 48, header.id);
    checksum(p)
}
pub fn activated(p: &[u8; PAGE_BYTES], h: &DeviceHeader) -> bool {
    verify(p, ACTIVE_MAGIC).is_ok()
        && p[16..32] == h.group
        && p[32..48] == h.uuid
        && get32(p, 48).is_ok_and(|id| id == h.id)
        && p[12..16].iter().all(|b| *b == 0)
        && p[52..CHECKSUM_OFFSET].iter().all(|b| *b == 0)
}

pub fn segment(header: &DeviceHeader, id: u64, generation: u64) -> [u8; PAGE_BYTES] {
    let mut p = base(SEGMENT_MAGIC);
    p[16..32].copy_from_slice(&header.group);
    p[32..48].copy_from_slice(&header.uuid);
    put32(&mut p, 48, header.id);
    put64(&mut p, 56, id);
    put64(&mut p, 64, generation);
    checksum(p)
}
pub fn check_segment(
    p: &[u8; PAGE_BYTES],
    header: &DeviceHeader,
    id: u64,
    generation: u64,
) -> Result<()> {
    let found = decode_segment_generation(p, header, id)?;
    if found != generation {
        return Err(Error::corruption("stale or foreign segment identity"));
    }
    Ok(())
}

/// Validate a physical segment header page and return its positive allocation generation.
pub fn decode_segment_generation(
    p: &[u8; PAGE_BYTES],
    header: &DeviceHeader,
    id: u64,
) -> Result<u64> {
    verify(p, SEGMENT_MAGIC)?;
    let generation = get64(p, 64)?;
    if p[16..32] != header.group
        || p[32..48] != header.uuid
        || get32(p, 48)? != header.id
        || get64(p, 56)? != id
        || generation == 0
    {
        return Err(Error::corruption("stale or foreign segment identity"));
    }
    zero(&p[12..16])?;
    zero(&p[52..56])?;
    zero(&p[72..CHECKSUM_OFFSET])?;
    Ok(generation)
}

pub fn physical(address: Address) -> Result<u64> {
    if address.generation == 0
        || address.offset < PAGE_BYTES as u32
        || address.offset as u64 >= SEGMENT_BYTES
    {
        return Err(Error::corruption("invalid local physical address"));
    }
    address
        .segment
        .checked_mul(SEGMENT_BYTES)
        .and_then(|n| n.checked_add(DATA_START))
        .and_then(|n| n.checked_add(address.offset as u64))
        .ok_or_else(|| Error::corruption("physical address overflow"))
}

fn encode_cursor(p: &mut [u8; PAGE_BYTES], at: usize, cursor: Option<&Cursor>) {
    let Some(c) = cursor else {
        put64(p, at, u64::MAX);
        return;
    };
    put64(p, at, c.segment);
    put32(p, at + 8, c.used);
    put64(p, at + 12, c.generation);
}
fn decode_cursor(p: &[u8; PAGE_BYTES], at: usize) -> Result<Option<Cursor>> {
    if get64(p, at)? == u64::MAX {
        zero(&p[at + 8..at + 20])?;
        return Ok(None);
    }
    Ok(Some(Cursor {
        segment: get64(p, at)?,
        used: get32(p, at + 8)?,
        generation: get64(p, at + 12)?,
    }))
}
