use crate::{
    chunking,
    format::{self, MANIFEST_MAGIC, RECEIPT_BYTES, corrupt},
};
use model::{ChunkId, PreparedReceipt, Result};
use std::{
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::Path,
};

pub(crate) const RECORD_BYTES: u64 = 52;
#[derive(Clone, Copy, Debug)]
pub(crate) struct Record {
    pub offset: u64,
    pub length: u32,
    pub hash: ChunkId,
}

impl Record {
    fn encode(self) -> [u8; RECORD_BYTES as usize] {
        let mut b = [0; RECORD_BYTES as usize];
        b[..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..12].copy_from_slice(&self.length.to_le_bytes());
        b[12..44].copy_from_slice(&self.hash.0);
        let hash = blake3::hash(&b[..44]);
        b[44..].copy_from_slice(&hash.as_bytes()[..8]);
        b
    }
    fn decode(b: [u8; RECORD_BYTES as usize]) -> Result<Self> {
        if blake3::hash(&b[..44]).as_bytes()[..8] != b[44..] {
            return Err(corrupt("Manifest record checksum mismatch"));
        }
        let record = Self {
            offset: u64::from_le_bytes(b[..8].try_into().unwrap()),
            length: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            hash: ChunkId(b[12..44].try_into().unwrap()),
        };
        if record.length == 0
            || record.length as usize > chunking::MAX_BYTES
            || record.offset.checked_add(record.length as u64).is_none()
        {
            return Err(corrupt("invalid Manifest range"));
        }
        Ok(record)
    }
}

pub(crate) struct Writer {
    file: File,
}
impl Writer {
    pub fn create(path: &Path) -> Result<Self> {
        format::remove(path)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&[0u8; RECEIPT_BYTES])?;
        Ok(Self { file })
    }
    pub fn append(&mut self, record: Record) -> Result<()> {
        self.file.write_all(&record.encode())?;
        Ok(())
    }
    pub fn finish(mut self, receipt: &PreparedReceipt) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file
            .write_all(&format::encode_receipt(receipt, MANIFEST_MAGIC))?;
        self.file.sync_all()?;
        Ok(())
    }
}

pub(crate) struct Reader {
    file: File,
    pub receipt: PreparedReceipt,
    pub records: u64,
}
impl Reader {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut b = [0; RECEIPT_BYTES];
        format::read_exact(&mut file, &mut b)?;
        let receipt = format::decode_receipt(&b, MANIFEST_MAGIC)?;
        let length = file.metadata()?.len();
        let remaining = length
            .checked_sub(RECEIPT_BYTES as u64)
            .ok_or_else(|| corrupt("truncated Manifest"))?;
        if remaining % RECORD_BYTES != 0 {
            return Err(corrupt("invalid Manifest file length"));
        }
        let records = remaining / RECORD_BYTES;
        if (records == 0) != (receipt.logical_bytes == 0) {
            return Err(corrupt("empty Manifest length mismatch"));
        }
        if records != 0 {
            let mut reader = Self {
                file,
                receipt,
                records,
            };
            if reader.record(0)?.offset != 0 {
                return Err(corrupt("Manifest does not start at zero"));
            }
            let last = reader.record(records - 1)?;
            if last.offset + u64::from(last.length) != reader.receipt.logical_bytes {
                return Err(corrupt("Manifest terminal range mismatch"));
            }
            return Ok(reader);
        }
        Ok(Self {
            file,
            receipt,
            records,
        })
    }
    pub fn record(&mut self, index: u64) -> Result<Record> {
        if index >= self.records {
            return Err(corrupt("Manifest record index out of bounds"));
        }
        let offset = index
            .checked_mul(RECORD_BYTES)
            .and_then(|n| n.checked_add(RECEIPT_BYTES as u64))
            .ok_or_else(|| corrupt("Manifest offset overflow"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        let mut b = [0; RECORD_BYTES as usize];
        format::read_exact(&mut self.file, &mut b)?;
        Record::decode(b)
    }
    pub fn find(&mut self, offset: u64) -> Result<u64> {
        let (mut low, mut high) = (0, self.records);
        while low < high {
            let mid = low + (high - low) / 2;
            let record = self.record(mid)?;
            if record.offset + u64::from(record.length) <= offset {
                low = mid + 1
            } else {
                high = mid
            }
        }
        if low == self.records {
            return Err(corrupt("Manifest does not cover range"));
        }
        let record = self.record(low)?;
        if record.offset > offset {
            return Err(corrupt("Manifest gap"));
        }
        Ok(low)
    }
    pub fn validate(&mut self, mut consume: impl FnMut(Record) -> Result<()>) -> Result<()> {
        let mut offset = 0u64;
        for index in 0..self.records {
            let record = self.record(index)?;
            if record.offset != offset {
                return Err(corrupt("non-contiguous Manifest"));
            }
            offset += u64::from(record.length);
            consume(record)?;
        }
        if offset != self.receipt.logical_bytes {
            return Err(corrupt("Manifest logical length mismatch"));
        }
        Ok(())
    }
}
