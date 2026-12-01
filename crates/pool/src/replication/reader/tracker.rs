use super::ReadReport;
use contracts::replication::{STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, ShardStore};
use model::{Error, Result};
use std::collections::BTreeSet;
use volume::{Store, budget::MemoryLease};

pub(super) const REPAIR_WINDOW_CHUNKS: usize = 8;

pub(super) enum PeerFetchStatus {
    Ok,
    Corrupt,
    Missing,
}

pub(super) enum ShardFetchFailure {
    Corrupt,
    Missing,
    Fatal(Error),
}

/// Reserves the largest bounded repair window (up to [`REPAIR_WINDOW_CHUNKS`] × 64 KiB)
/// permitted by `store`'s memory budget, gracefully stepping down to 1 chunk (`STRIPE_CHUNK_BYTES`).
pub(super) fn acquire_repair_window(
    store: &Store,
    buffer_count: usize,
    shard_bytes: u64,
) -> Result<(usize, MemoryLease)> {
    let max_chunks = usize::try_from(shard_bytes.div_ceil(STRIPE_CHUNK_BYTES as u64))
        .unwrap_or(REPAIR_WINDOW_CHUNKS)
        .clamp(1, REPAIR_WINDOW_CHUNKS);
    let mut chunks = max_chunks;
    while chunks > 1 {
        let window_bytes = chunks * STRIPE_CHUNK_BYTES;
        if let Ok(lease) = store.reserve_memory(buffer_count * window_bytes) {
            return Ok((window_bytes, lease));
        }
        chunks /= 2;
    }
    let lease = store.reserve_memory(buffer_count * STRIPE_CHUNK_BYTES)?;
    Ok((STRIPE_CHUNK_BYTES, lease))
}

pub(super) fn fetch_peer_range(
    client: Option<&dyn ShardStore>,
    key: ShardKey,
    offset: u64,
    expected_len: usize,
    shard_bytes: u64,
    expected_digest: ShardDigest,
    buf: &mut Vec<u8>,
) -> PeerFetchStatus {
    buf.clear();
    let Some(client) = client else {
        return PeerFetchStatus::Missing;
    };
    match client.get_shard_range(key, offset, expected_len as u64, buf) {
        Ok(meta)
            if meta.len == shard_bytes
                && meta.digest == expected_digest
                && buf.len() == expected_len =>
        {
            PeerFetchStatus::Ok
        }
        Ok(_) | Err(Error::Corruption(_)) => PeerFetchStatus::Corrupt,
        Err(_) => PeerFetchStatus::Missing,
    }
}

pub(super) struct ReportTracker {
    pub(super) degraded: bool,
    any_local: bool,
    any_global: bool,
    pub(super) known_bad: Vec<bool>,
    corrupted: BTreeSet<u8>,
    missing: BTreeSet<u8>,
    pub(super) shards_read: BTreeSet<u8>,
}

impl ReportTracker {
    pub(super) fn new(total_shards: usize) -> Self {
        Self {
            degraded: false,
            any_local: false,
            any_global: false,
            known_bad: vec![false; total_shards],
            corrupted: BTreeSet::new(),
            missing: BTreeSet::new(),
            shards_read: BTreeSet::new(),
        }
    }

    pub(super) fn mark_corrupt(&mut self, idx: u8) {
        self.degraded = true;
        self.known_bad[usize::from(idx)] = true;
        self.corrupted.insert(idx);
    }

    pub(super) fn mark_missing(&mut self, idx: u8) {
        self.degraded = true;
        self.known_bad[usize::from(idx)] = true;
        self.missing.insert(idx);
    }

    pub(super) fn record_local_repair(&mut self) {
        self.any_local = true;
    }

    pub(super) fn record_global_repair(&mut self) {
        self.any_global = true;
    }

    pub(super) fn finish(self) -> ReadReport {
        ReadReport {
            degraded: self.degraded,
            local_lrc_repair: self.any_local && !self.any_global,
            corrupted_shards: self.corrupted.into_iter().collect(),
            missing_shards: self.missing.into_iter().collect(),
            shards_read: self.shards_read.into_iter().collect(),
            range_bytes_fetched: 0,
        }
    }
}
