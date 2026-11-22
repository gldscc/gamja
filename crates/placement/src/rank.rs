//! Weighted rendezvous scoring for control-plane placement. Data paths use published routes.
use model::ChunkId;

/// Limit ranking work per Pool and bound the largest relative weight.
pub const MAX_WEIGHT: u8 = 32;

/// Treat each unit of weight as an independent rendezvous ticket. Keep the
/// largest ticket, so adding a candidate never reorders existing candidates.
pub fn score(key: ChunkId, pool: [u8; 16], weight: u8) -> u64 {
    debug_assert!((1..=MAX_WEIGHT).contains(&weight));
    let mut input = [0u8; 49];
    input[..32].copy_from_slice(&key.0);
    input[32..48].copy_from_slice(&pool);
    (0..weight)
        .map(|ticket| {
            input[48] = ticket;
            let hash = ChunkId::from_bytes(&input);
            u64::from_be_bytes(hash.0[..8].try_into().expect("fixed hash prefix"))
        })
        .max()
        .unwrap_or(0)
}

/// Block placement keys use durable volume identity and stripe position.
/// The physical shard owning a stripe may be assigned after ranking.
pub fn block_key(volume: [u8; 16], lane: u32) -> ChunkId {
    let mut input = [0u8; 21];
    input[0] = b'b';
    input[1..17].copy_from_slice(&volume);
    input[17..].copy_from_slice(&lane.to_be_bytes());
    ChunkId::from_bytes(&input)
}
