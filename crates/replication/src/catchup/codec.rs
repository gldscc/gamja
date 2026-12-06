use super::{FRAME_HEADER_BYTES, FRAME_MAGIC, MAX_FRAME_BODY_BYTES};
use contracts::replication::AuthorityTerm;
use model::{
    ChunkId, Error, Result,
    binary::{ByteCursor, checked_u32_len, frame},
};

pub(super) fn encode_frame_header(
    first_order: u64,
    last_order: u64,
    entry_term: AuthorityTerm,
    digest: ChunkId,
    body: &[u8],
) -> Result<[u8; FRAME_HEADER_BYTES]> {
    let body_len = checked_u32_len(body.len(), "catchup_frame_body")?;
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    hdr[..8].copy_from_slice(FRAME_MAGIC);
    hdr[8..16].copy_from_slice(&first_order.to_be_bytes());
    hdr[16..24].copy_from_slice(&last_order.to_be_bytes());
    hdr[24..32].copy_from_slice(&entry_term.get().to_be_bytes());
    hdr[32..64].copy_from_slice(&digest.0);
    hdr[64..68].copy_from_slice(&body_len.to_be_bytes());
    let hash = frame::checksum(&hdr[..68], body);
    hdr[68..100].copy_from_slice(&hash);
    Ok(hdr)
}

#[allow(clippy::type_complexity)]
pub(super) fn parse_frame_header(
    hdr: &[u8; FRAME_HEADER_BYTES],
) -> Result<(u64, u64, AuthorityTerm, ChunkId, u32, [u8; 32])> {
    let mut cursor = ByteCursor::new(hdr);
    if cursor.read_bytes::<8>()? != *FRAME_MAGIC {
        return Err(Error::Corruption("invalid catchup frame magic".into()));
    }
    let first_order = cursor.read_u64_be()?;
    let last_order = cursor.read_u64_be()?;
    let entry_term = AuthorityTerm(cursor.read_u64_be()?);
    let digest = ChunkId(cursor.read_bytes::<32>()?);
    let body_len = cursor.read_u32_be()?;
    let checksum = cursor.read_bytes::<32>()?;
    cursor.finish()?;
    if first_order == 0
        || last_order < first_order
        || entry_term.validate().is_err()
        || body_len == 0
        || body_len as usize > MAX_FRAME_BODY_BYTES
    {
        return Err(Error::Corruption(
            "invalid catchup frame header fields".into(),
        ));
    }
    Ok((
        first_order,
        last_order,
        entry_term,
        digest,
        body_len,
        checksum,
    ))
}
