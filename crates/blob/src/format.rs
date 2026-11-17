use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub const RECEIPT_BYTES: usize = 108;
pub const MANIFEST_MAGIC: &[u8; 8] = b"GAMJAM02";
pub const COMMITTED_MAGIC: &[u8; 8] = b"GAMJAC02";
pub const ABORTED_MAGIC: &[u8; 8] = b"GAMJAA02";

pub fn corrupt(message: impl Into<String>) -> Error {
    Error::Corruption(message.into())
}
pub fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}
pub fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub fn read_exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<()> {
    input.read_exact(bytes).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt("truncated disk record")
        } else {
            e.into()
        }
    })
}
pub fn encode_receipt(receipt: &PreparedReceipt, magic: &[u8; 8]) -> [u8; RECEIPT_BYTES] {
    let mut b = [0; RECEIPT_BYTES];
    b[..8].copy_from_slice(magic);
    b[8..12].copy_from_slice(&2u32.to_le_bytes());
    b[12..20].copy_from_slice(&receipt.dataset_id.0.to_le_bytes());
    b[20..36].copy_from_slice(&receipt.operation_id.0.to_le_bytes());
    b[36..44].copy_from_slice(&receipt.logical_bytes.to_le_bytes());
    b[44..76].copy_from_slice(&receipt.content_hash.0);
    let h = blake3::hash(&b[..76]);
    b[76..].copy_from_slice(h.as_bytes());
    b
}
pub fn decode_receipt(b: &[u8; RECEIPT_BYTES], magic: &[u8; 8]) -> Result<PreparedReceipt> {
    if &b[..8] != magic
        || b[8..12] != 2u32.to_le_bytes()
        || blake3::hash(&b[..76]).as_bytes() != &b[76..]
    {
        return Err(corrupt("invalid receipt version or checksum"));
    }
    Ok(PreparedReceipt {
        dataset_id: DatasetId(u64::from_le_bytes(b[12..20].try_into().unwrap())),
        operation_id: OperationId(u128::from_le_bytes(b[20..36].try_into().unwrap())),
        logical_bytes: u64::from_le_bytes(b[36..44].try_into().unwrap()),
        content_hash: ChunkId(b[44..76].try_into().unwrap()),
    })
}
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|x| x.to_str())
            .unwrap_or("record")
    ));
    remove(&temporary)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)?;
    sync_directory(path.parent().unwrap()).map_err(|e| {
        Error::OutcomeUnknown(format!("record published but directory sync failed: {e}"))
    })
}
