//! Binary codecs with fail-closed BLAKE3 integrity verification for SPFresh
//! [`CentroidDirectory`](super::CentroidDirectory) (`GJSPCD01`) and
//! [`PostingList`](super::list::PostingList) (`GJSPFR01`).

#![forbid(unsafe_code)]

mod header;
mod lists;

/// Durable owner stamp for the v2 SPFresh directory format.
pub const DIRECTORY_FORMAT_STAMP: [u8; 4] = header::DIR_FORMAT_VERSION.to_le_bytes();
pub mod migration;

pub(crate) use lists::{decode_posting_list, encode_posting_list};

use crate::{Error, Result};

const FORMAT_VERSION: u32 = 1;

fn write_f32_slice(src: &[f32], out: &mut Vec<u8>) {
    for &v in src {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Corruption("SPFresh decode offset overflow".into()))?;
        if end > self.data.len() {
            return Err(Error::Corruption("truncated SPFresh encoded buffer".into()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        model::binary::read_u64_le(self.read_bytes(8)?)
    }

    fn read_f32_vec(&mut self, count: usize) -> Result<Vec<f32>> {
        let bytes = self.read_bytes(
            count
                .checked_mul(4)
                .ok_or_else(|| Error::Corruption("f32 vec byte count overflow".into()))?,
        )?;
        let (chunks, _) = bytes.as_chunks::<4>();
        Ok(chunks.iter().map(|c| f32::from_le_bytes(*c)).collect())
    }

    fn read_u64_vec(&mut self, count: usize) -> Result<Vec<u64>> {
        let bytes = self.read_bytes(
            count
                .checked_mul(8)
                .ok_or_else(|| Error::Corruption("u64 vec byte count overflow".into()))?,
        )?;
        let (chunks, _) = bytes.as_chunks::<8>();
        Ok(chunks.iter().map(|c| u64::from_le_bytes(*c)).collect())
    }
}
