use crate::{Error, Result};

/// Stable local device identity; device paths and process ownership are not persistent addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    pub device: u32,
    pub segment: u64,
    pub generation: u64,
    pub offset: u32,
}
impl Address {
    pub const ENCODED_BYTES: usize = 24;
    pub fn encode(self) -> [u8; 24] {
        let mut b = [0; 24];
        b[..4].copy_from_slice(&self.device.to_be_bytes());
        b[4..12].copy_from_slice(&self.segment.to_be_bytes());
        b[12..20].copy_from_slice(&self.generation.to_be_bytes());
        b[20..].copy_from_slice(&self.offset.to_be_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 24 {
            return Err(Error::Corruption("invalid physical address length".into()));
        }
        let address = Self {
            device: u32::from_be_bytes(b[..4].try_into().unwrap()),
            segment: u64::from_be_bytes(b[4..12].try_into().unwrap()),
            generation: u64::from_be_bytes(b[12..20].try_into().unwrap()),
            offset: u32::from_be_bytes(b[20..].try_into().unwrap()),
        };
        if address.generation == 0 || address.offset as u64 >= crate::SEGMENT_BYTES {
            return Err(Error::Corruption("invalid physical address".into()));
        }
        Ok(address)
    }
}
